"""Trace API names and module offsets only; never capture network or user data."""
import os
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
// Test only on a disposable runner, with no connected devices. At this exact
// observed return site ServerUnit stores AL to a field. The expected bytes and
// SHA-256-checked executable are required; no executable on disk is modified.
const candidate = Process.getModuleByName('BestFlashTool.exe').base.add(0x913a02);
let candidateInstalled = false;
let attempts = 0;
const candidateTimer = setInterval(function() {
    if (candidateInstalled || attempts++ > 300) { clearInterval(candidateTimer); return; }
    try {
        const b = Array.from(new Uint8Array(candidate.readByteArray(6))).map(x => x.toString(16).padStart(2, '0')).join('');
        if (b !== '8b55fc884218') return;
        Interceptor.attach(candidate, { onEnter(args) {
            const old = this.context.eax.toUInt32();
            this.context.eax = ptr((old & 0xffffff00) | 1);
            send({kind:'candidate_applied', old:old & 255});
        }});
        candidateInstalled = true;
        send({kind:'candidate_ready'});
    } catch (_) {}
}, 100);
let exceptionsReported = 0;
const raiseException = Process.getModuleByName('kernel32.dll').getExportByName('RaiseException');
Interceptor.attach(raiseException, { onEnter(args) {
    if (args[0].toUInt32() === 0x0eedfade && exceptionsReported++ < 5) {
        send({kind:'delphi_exception', frames:frames(this.context)});
    }
}});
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
const createWindow = Process.getModuleByName('user32.dll').getExportByName('CreateWindowExW');
Interceptor.attach(createWindow, {onEnter(args) {
    let name = '';
    try { name = args[1].readUtf16String() || ''; } catch (_) { return; }
    if (name.toLowerCase() === 'tmessageform') send({kind:'dialog_stack', frames:frames(this.context)});
}});
send({kind:'ready'});
'''

def main():
    if len(sys.argv) != 3:
        raise SystemExit('EXE and PID file required')
    device = frida.get_local_device()
    pid = None
    try:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('GITHUB_', 'RUNNER_', 'ACTIONS_', 'GH_')) and k.upper() != 'CI'}
        exe = os.path.abspath(sys.argv[1])
        pid = device.spawn([exe], cwd=os.path.dirname(exe), env=env)
        session = device.attach(pid)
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
                elif payload.get('kind') == 'candidate_applied':
                    print('Prueba candidato aplicado; resultado original: ' + str(payload.get('old')), flush=True)
                elif payload.get('kind') == 'candidate_ready':
                    print('Prueba candidato preparada', flush=True)
                elif payload.get('kind') == 'candidate_mismatch':
                    print('Prueba candidato cancelada: bytes distintos', flush=True)
                elif payload.get('kind') == 'delphi_exception':
                    print('Excepción Delphi: ' + ' | '.join(payload.get('frames', [])), flush=True)
                elif payload.get('kind') == 'function_entry':
                    print('Prueba función de red: entrada', flush=True)
                elif payload.get('kind') == 'function_return':
                    print('Prueba función de red: retorno ' + str(payload.get('value')), flush=True)
                elif payload.get('kind') == 'quit_suppressed':
                    print('Prueba temporal: solicitud de cierre interceptada', flush=True)
                elif payload.get('kind') == 'ready':
                    print('Traza instalada', flush=True)
            elif message.get('type') == 'error':
                print('Falló la instrumentación de diálogo', flush=True)
        script.on('message', on_message)
        script.load()
        device.resume(pid)
        with open(sys.argv[2], 'w', encoding='ascii') as f:
            f.write(str(pid))
        print('Proceso iniciado para diagnóstico', flush=True)
        for _ in range(100):
            if session.is_detached:
                break
            time.sleep(1)
        session.detach()
    except Exception as exc:
        print('Traza no disponible: ' + type(exc).__name__, flush=True)
        if pid is not None:
            try: device.kill(pid)
            except Exception: pass

if __name__ == '__main__':
    main()
