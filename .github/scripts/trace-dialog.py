"""Trace only creation of BFT's error dialog; do not collect network or user data."""
import sys
import time
import frida

AGENT = r'''
const createWindow = Process.getModuleByName('user32.dll').getExportByName('CreateWindowExW');
Interceptor.attach(createWindow, {
    onEnter(args) {
        let name = '';
        try { name = args[1].readUtf16String() || ''; } catch (_) { return; }
        if (name.toLowerCase() !== 'tmessageform') return;
        const frames = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 16).map(function(addr) {
            const module = Process.findModuleByAddress(addr);
            return module ? module.name + '+' + addr.sub(module.base) : 'unmapped';
        });
        send({kind: 'dialog_stack', frames: frames});
        const addresses = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 13);
        addresses.forEach(function(addr) {
            const mod = Process.findModuleByAddress(addr);
            if (!mod || mod.name.toLowerCase() !== 'bestflashtool.exe') return;
            try {
                const bytes = new Uint8Array(addr.sub(40).readByteArray(64));
                const code = Array.from(bytes).map(function(x) { return x.toString(16).padStart(2, '0'); }).join('');
                send({kind: 'code', offset: addr.sub(mod.base).toString(), code: code});
            } catch (_) {}
        });
    }
});
send({kind: 'ready'});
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
                elif payload.get('kind') == 'code':
                    print('Codigo ' + payload.get('offset', '') + ': ' + payload.get('code', ''), flush=True)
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
