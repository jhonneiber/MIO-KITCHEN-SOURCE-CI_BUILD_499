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
    }
});
rpc.exports = {
    readcode(offset) {
        const base = Process.getModuleByName('BestFlashTool.exe').base;
        const bytes = new Uint8Array(base.add(offset).sub(48).readByteArray(96));
        return Array.from(bytes).map(x => x.toString(16).padStart(2, '0')).join('');
    }
};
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
        for second in range(55):
            if session.is_detached:
                break
            if second == 12:
                for offset in [0x2034a4, 0x2034d2, 0x2034ef, 0x20363b, 0x203807, 0x26b90b, 0x26b4e6, 0x26b4a1, 0x277811]:
                    try:
                        print('Codigo ' + hex(offset) + ': ' + script.exports_sync.readcode(offset), flush=True)
                    except Exception:
                        print('Codigo ' + hex(offset) + ': no disponible', flush=True)
            time.sleep(1)
        session.detach()
    except Exception as exc:
        print('Traza no disponible: ' + type(exc).__name__, flush=True)

if __name__ == '__main__':
    main()
