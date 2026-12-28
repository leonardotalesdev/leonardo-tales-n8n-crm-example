// Exact, single-use observation sites. No source file is rewritten.
// Never patch the Gateway, the workflow builder, the SQL or any decision.
export function instrument(name, original) {
  let code = original;
  const site = (needle, repl) => {
    if (code.split(needle).length !== 2) throw Error('Observation site mismatch in ' + name);
    code = code.replace(needle, () => repl);
  };
  const after = (needle, extra) => site(needle,needle + extra);
  const before = (needle, extra) => site(needle,extra + needle);
  if (name === 'gateway-run.mjs') {
    site('spawnSync(bin,[bridgePath,...args],','__lt.child(spawnSync,bin,[bridgePath,...args],');
  } else if (name === 'screen.mjs') {
    site('execFileSync(process.execPath,[app,...args],','__lt.screen(execFileSync,process.execPath,[app,...args],');
  } else if (name === 'app/bridge.mjs') {
    after('async execute(input) {','__lt.record("handler",{requestId:input.requestId,operationKey:process.argv[3]});');
    const arg = "{ runId: 'local-intake-' + id, operationKey: id, input }";
    site('await gateway.execute('+arg+');','await gateway.execute(__lt.operation('+arg+'));__lt.receipt("return",result);');
    after('const receipt=await (await inspector).inspect(id);','__lt.receipt("inspect",receipt);');
    const kill = "process.kill(process.pid,'SIGKILL');";
    const condition = "if (process.env.PILOT_CRASH === 'before-commit') ";
    site(condition+kill,condition+'{__lt.record("signal-send",{target:process.pid,signal:"SIGKILL"});'+kill+'}');
  } else return original;
  return 'const __lt=globalThis[Symbol.for("lt.p14.measure")];\n'+
    (name === 'screen.mjs' ? '' : '__lt.ready();\n') + code;
}
