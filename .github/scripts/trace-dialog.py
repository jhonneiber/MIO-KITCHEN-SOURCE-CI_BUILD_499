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
const interesting = {
    'ws2_32.dll': ['connect', 'WSAConnect'],
    'wininet.dll': ['InternetOpenUrlW', 'InternetOpenUrlA', 'InternetConnectW', 'InternetConnectA', 'HttpSendRequestW', 'HttpSendRequestA'],
    'winhttp.dll': ['WinHttpConnect', 'WinHttpSendRequest', 'WinHttpReceiveResponse']
};
Process.attachModuleObserver({
    onAdded(module) {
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
const createWindow = Process.getModuleByName('user32.dll').getExportByName('CreateWindowExW');
Interceptor.attach(createWindow, {onEnter(args) {
    let name = '';
    try { name = args[1].readUtf16String() || ''; } catch (_) { return; }
    if (name.toLowerCase() === 'tmessageform') send({kind:'dialog_stack', frames:frames(this.context)});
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
