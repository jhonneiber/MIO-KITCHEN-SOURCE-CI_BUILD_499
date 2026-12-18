"""Trace API names and module offsets only; never capture network or user data."""
import sys
import time
import frida

AGENT = r'''
function frames(ctx) {
    return Thread.backtrace(ctx, Backtracer.ACCURATE).slice(0, 16).map(function(addr) {
        const m = Process.findModuleByAddress(addr);
        return m ? m.name + '+' + addr.sub(m.base) : 'unmapped';
    });
}
const installed = {};
function inspectSsl(module) {
    const name = module.name.toLowerCase();
    if (name !== 'ssleay32.dll' && name !== 'libssl-1_1.dll' && name !== 'libssl-3.dll') return;
    const key = name + '!SSL_read';
    if (installed[key]) return;
    const p = module.findExportByName('SSL_read');
    if (!p) return;
    installed[key] = true;
    Interceptor.attach(p, {
        onEnter(args) { this.buffer = args[1]; },
        onLeave(ret) {
            const n = ret.toInt32();
            if (n < 12) return;
            try {
                // Only emit an HTTP status code; never retain response body or credentials.
                const prefix = this.buffer.readUtf8String(Math.min(n, 16));
                const match = /^HTTP\/\d\.\d (\d{3})/.exec(prefix);
                if (match) send({kind:'http_status', status:match[1]});
            } catch (_) {}
        }
    });
}
const interesting = {
    'ws2_32.dll': ['connect', 'WSAConnect'],
    'wininet.dll': ['InternetOpenUrlW', 'InternetOpenUrlA', 'InternetConnectW', 'InternetConnectA', 'HttpSendRequestW', 'HttpSendRequestA'],
    'winhttp.dll': ['WinHttpConnect', 'WinHttpSendRequest', 'WinHttpReceiveResponse']
};
Process.attachModuleObserver({
    onAdded(module) {
        inspectSsl(module);
        const names = interesting[module.name.toLowerCase()];
        if (!names) return;
        names.forEach(function(name) {
            const key = module.name.toLowerCase() + '!' + name;
            if (installed[key]) return;
            const p = module.findExportByName(name);
            if (!p) return;
            installed[key] = true;
            Interceptor.attach(p, {onEnter(args) {
                send({kind:'network_stack', name:key, frames:frames(this.context)});
            }});
        });
    }
});
// VM-only experiment: suppress a quit message after BFT creates an error dialog.
// This does not patch the executable and does not assert the application is usable.
let errorDialogSeen = false;
const quit = Process.getModuleByName('user32.dll').getExportByName('PostQuitMessage');
const originalQuit = new NativeFunction(quit, 'void', ['int']);
Interceptor.replace(quit, new NativeCallback(function(code) {
    if (errorDialogSeen) { send({kind:'quit_suppressed'}); return; }
    originalQuit(code);
}, 'void', ['int']));
const createWindow = Process.getModuleByName('user32.dll').getExportByName('CreateWindowExW');
Interceptor.attach(createWindow, {onEnter(args) {
    let name = '';
    try { name = args[1].readUtf16String() || ''; } catch (_) { return; }
    if (name.toLowerCase() === 'tmessageform') { errorDialogSeen = true; send({kind:'dialog_stack', frames:frames(this.context)}); }
}});
send({kind:'ready'});
'''

def main():
    if len(sys.argv) != 2:
        raise SystemExit('PID required')
    try:
        session = frida.attach(int(sys.argv[1]))
        script = session.create_script(AGENT)
        def on_message(message, data):
            if message.get('type') == 'send':
                payload = message.get('payload', {})
                if payload.get('kind') == 'dialog_stack':
                    print('Pila al crear diálogo: ' + ' | '.join(payload.get('frames', [])), flush=True)
                elif payload.get('kind') == 'network_stack':
                    print('Pila de red ' + payload.get('name', '') + ': ' + ' | '.join(payload.get('frames', [])), flush=True)
                elif payload.get('kind') == 'http_status':
                    print('Estado HTTP recibido: ' + payload.get('status', ''), flush=True)
                elif payload.get('kind') == 'quit_suppressed':
                    print('Prueba temporal: solicitud de cierre interceptada', flush=True)
                elif payload.get('kind') == 'ready':
                    print('Traza instalada', flush=True)
            elif message.get('type') == 'error':
                print('Falló la instrumentación de diálogo', flush=True)
        script.on('message', on_message)
        script.load()
        for _ in range(55):
            if session.is_detached:
                break
            time.sleep(1)
        session.detach()
    except Exception as exc:
        print('Traza no disponible: ' + type(exc).__name__, flush=True)

if __name__ == '__main__':
    main()
