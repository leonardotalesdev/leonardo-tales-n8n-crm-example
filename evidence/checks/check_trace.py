"""Evidence suite offline event grammar. Compare all bridge activity with independent files."""
from datetime import timedelta
from pathlib import Path
import re
from check_state import require, read, decode, sha, digest, encode, inspect_sql, timestamp

BASE = Path(__file__).resolve().parents[1] / "trusted"
SPEC = decode(read(BASE / "probe/spec.json"))
DRIVER, BRIDGE = "gateway-run.mjs", "app/bridge.mjs"
TRANSFORMED = decode(read(BASE.parent / "checks/transformed.json"))
T11, T02, T05, A, B, X, Y = KEYS = (
    "p14-t11", "p14-t02", "p14-t05", "p14-t09a", "p14-t09b", "p14-t10a", "p14-t10b"
)
CLI_ORDER = (T02, T05, B, A, X, Y, T11)
WRITERS = (B, X, Y)
REASONS = {
    T02: ("BLOCKED", "approval-denied"),
    T05: ("CONFLICT", "operation-conflict"),
    A: ("UNKNOWN", "reconciliation-required"),
    T11: ("BLOCKED", "expired"),
    **{key: ("EXECUTED", "confirmed-success") for key in WRITERS}
}


def trace_rows(e, run):
    buf = read(e / "measure.jsonl")
    require(buf.endswith(b"\n"), "incomplete trace")
    previous, rows = None, []
    for seq, line in enumerate(buf.splitlines(), 1):
        row = decode(line)
        require(set(row) == {"run", "at", "seq", "prev", "tag", "pid", "ppid", "execution", "event", "fields"}
                and type(row["seq"]) is int and row["seq"] == seq and row["prev"] == previous
                and row["run"] == run and type(row["pid"]) is int and row["pid"] > 0
                and type(row["ppid"]) is int and row["ppid"] >= 0, "trace chain")
        timestamp(row["at"])
        rows.append(row)
        previous = sha(line)
    require(rows and digest(decode(read(e / "finished.json"))) == digest(dict(run=run, trace=sha(buf))),
            "trace completion")
    return rows


def sql_hashes():
    # Identify each fixed literal statement by purpose, not source line number.
    code = read(BASE / "source" / BRIDGE).decode()
    literals = [a or b for a, b in re.findall(
        r"""db\.(?:prepare|exec)\((?:'([^']*)'|"([^"]*)")\)""", code)]
    fields = {
        "begin": "BEGIN IMMEDIATE", "commit": "COMMIT",
        "schema": "CREATE TABLE IF NOT EXISTS inquiry_write_proofs ",
        "inquiry": "INSERT INTO inquiries ", "proof": "INSERT INTO inquiry_write_proofs ",
        "list": "SELECT request_id, source, company, request_text FROM inquiries ORDER BY",
        "row": "SELECT request_id,source,company,request_text FROM inquiries WHERE",
        "exists": "SELECT 1 FROM sqlite_schema WHERE",
        "link": "SELECT * FROM inquiry_write_proofs WHERE",
    }
    sql = {}
    for name, prefix in fields.items():
        matches = [q for q in literals if q.startswith(prefix)]
        require(len(matches) == 1, "SQL source: " + name)
        sql[name] = sha(matches[0].encode())
    return sql


def snapshots(d):
    rows = inspect_sql(read(d / "pilot-crm.sqlite"))
    require([row[0] for row in rows] == [A, X, Y], "physical CRM keys")
    # The JS snapshot is in SQLite column order, not sorted JSON key order.
    crm, proofs, ids = [], [], []
    shots = [dict(rows=[], proofs=[], crmHash=sha(encode([[], []])))]
    for writer, (key, source, company, text, aid, approval, inp, run, task) in zip(WRITERS, rows):
        require(run == "local-intake-" + writer, "target and writer binding")
        ids.append(key)
        crm.append(dict(request_id=key, source=source, company=company, request_text=text))
        proofs.append(dict(request_id=key, approval_id=aid, approval_digest=approval, input_digest=inp,
                           run_id=run, task_id=task))
        shots.append(dict(rows=ids.copy(), proofs=ids.copy(), crmHash=sha(encode([crm, proofs]))))
    return shots


class Reader:
    def __init__(self, d, e, run):
        self.d, self.e, self.run = d, e, run
        self.rows, self.index = trace_rows(e, run), 0
        self.boundary = decode(read(e / "boundary.json"))
        self.driver = self.boundary["pid"]
        self.parent = self.rows[0]["ppid"]
        self.pid = self.driver
        self.tag = "driver"
        self.pids = {self.driver}
        self.child_index = self.settled = self.held = self.entries = 0
        self.execution = None
        self.node = self.boundary["node"]
        self.shots = snapshots(d)
        self.hashes = sql_hashes()
        self.task = decode(read(d / "task.json"))
        self.pending = {k: decode(read(d / (k + "-pending.json"))) for k in KEYS}
        self.cases = decode(read(BASE / "cases.json"))
        self.inputs = self.cases["inputs"]
        self.ops = {}
        for path in (d / "gateway-state/state").glob("*/action-allowance/*.json"):
            op = decode(read(path))["record"]["payload"]
            if "key" in op:
                require(op["key"] not in self.ops, "duplicate operation")
                self.ops[op["key"]] = op
        require(set(self.ops) == set(self.inputs) == set(KEYS) and self.boundary["run"] == run,
                "operation set")
        require(self.inputs[B] == self.inputs[A] and self.inputs[B]["requestId"] == A and
                len({q["requestId"] for q in self.pending.values()}) == len(KEYS), "T09 identities")
        require(set(self.boundary["answerHashes"]) == set(self.boundary["waitingHashes"]) == set(KEYS),
                "boundary response set")
        self.nonces = set()
        self.cards = {}
        self.elapsed = self.observed_expiry = None
        self.outcomes = {}

    def take(self, event, expected=None):
        require(self.index < len(self.rows), "missing " + event)
        row = self.rows[self.index]
        self.index += 1
        require(row["event"] == event and row["tag"] == self.tag and row["pid"] == self.pid
                and row["execution"] == self.execution
                and row["ppid"] == (self.parent if self.tag == "driver" else self.driver),
                f"event {self.index}, expected {event}")
        if expected is not None:
            require(digest(row["fields"]) == digest(expected), f"fields at {self.index}, {event}")
        return row["fields"]

    def ready(self, cmd):
        files = SPEC["source"]
        entry = DRIVER if cmd == "driver" else BRIDGE
        js = [n for n in files if n.startswith("app/gateway/dist/") and n.endswith(".js") and "/cli/" not in n]
        require(len(js) == 27 and re.fullmatch(r"\d+\.\d+\.\d+", self.node), "runtime inventory")
        self.take("ready", dict(cmd=cmd, node=self.node, gateway=SPEC["gateway"],
                  packageHash=files["app/gateway/package.json"], modules={n: files[n] for n in js + [entry]},
                  instrumented={entry: TRANSFORMED[entry]}))

    def receipt(self, event, key, review=False, replay=False):
        decision, reason = ("APPROVAL_REQUIRED", "exact-approval-required") if review else REASONS[key]
        # T05 returns a receipt about the original input, even on a conflict.
        expected = dict(taskId=self.task["id"], operationKey=key, runId="local-intake-" + key,
                        action="crm.inquiry", requested=1, inputDigest=digest(self.inputs[key]),
                        proposalDigest=self.ops[key]["proposalDigest"], approvalRequestId=self.pending[key]["requestId"],
                        decision=decision, reason=reason, replayed=replay,
                        evidenceId="sqlite-" + key if decision == "EXECUTED" else None,
                        cap=7, held=self.held, settled=self.settled, remaining=7-self.held-self.settled)
        self.take(event, expected)

    def sql(self, site, method, conn=1):
        kind = "select" if site in ("list", "row", "exists", "link") else site
        fields = dict(connection=conn, kind=kind, method=method, sqlHash=self.hashes[site])
        self.take("sql-start", dict(**fields, transaction=kind not in ("begin", "select")))
        self.take("sql-return", dict(**fields, transaction=kind not in ("commit", "select"),
                  **({"changes": 1} if method == "run" else {})))

    def invocation(self, key, review, replay, cut):
        inp = self.cases["changed"] if key == T05 and not review else self.inputs[key]
        self.take("execute", dict(operationKey=key, requestId=inp["requestId"],
                                  runId="local-intake-" + key, inputDigest=digest(inp)))
        if not review and not replay:
            instant = timestamp(self.rows[self.index - 1]["at"])
            deadline = timestamp(self.pending[key]["expiresAt"])
            require(instant < timestamp(self.task["expiresAt"]) and
                    (instant >= self.observed_expiry if key == T11 else instant < deadline), "Gateway execution time")
        if not review and not replay and (cut or key in WRITERS):
            self.take("handler", dict(requestId=inp["requestId"], operationKey=key))
            self.entries += 1
            if cut:
                self.take("signal-send", dict(target=self.pid, signal="SIGKILL"))
                self.held += 1
                return
            self.sql("begin", "exec")
            self.sql("schema", "exec")
            for kind in ("inquiry", "proof"):
                self.sql(kind, "prepare")
                self.sql(kind, "run")
            self.sql("commit", "exec")
            self.settled += 1
        # Reject an intervening SQL or handler event on every other path.
        self.receipt("return", key, review, replay)

    def child(self, cmd, key, replay=False, cut=False):
        self.child_index += 1
        child = "b" + str(self.child_index)
        self.take("spawn", dict(child=child, cmd=cmd, screen=False))
        require(self.index < len(self.rows), "missing child")
        self.pid = self.rows[self.index]["pid"]
        require(self.pid not in self.pids, "bridge PID reused")
        self.pids.add(self.pid)
        self.tag = child
        self.ready(cmd)
        if cmd in ("review", "resume"):
            self.invocation(key, cmd == "review", replay, cut)
        elif cmd == "status":
            for method in ("prepare", "all"):
                self.sql("list", method)
            for site in ("row", "exists", "link"):
                for method in ("prepare", "get"):
                    self.sql(site, method, 2)
            self.receipt("inspect", key)
        exited = dict(child=child, pid=self.pid, signal="SIGKILL" if cut else None, status=None if cut else 0)
        self.tag, self.pid = "driver", self.driver
        self.take("exit", exited)

    def offer(self, key):
        self.child("review", key)
        receipt_at = timestamp(self.rows[self.index - 2]["at"])
        self.child("show", key)
        waiting = read(self.e / ("waiting-" + key + ".json"))
        whash = sha(waiting)
        self.take("waiting", dict(key=key, waitingHash=whash))
        preview = decode(waiting)
        card, nonce = preview["card"], preview["nonce"]
        require(nonce not in self.nonces and re.fullmatch("[a-f0-9]{32}", nonce), "unique nonce")
        self.nonces.add(nonce)
        self.cards[key] = card
        pending = self.pending[key]
        require(whash == self.boundary["waitingHashes"][key] and preview["key"] == key and
                timestamp(card["createdAt"]) <= receipt_at < timestamp(pending["expiresAt"]),
                "request creation and deadline")
        require(card["run"] == self.run and digest(card["request"]) == digest(pending)
                and card["proposalDigest"] == self.ops[key]["proposalDigest"]
                and card["inputDigest"] == digest(self.inputs[key]), "waiting card")
        raw = read(self.d.parent.parent / "operator/submitted" / (key + ".json"))
        answer = decode(raw)
        decision = "DENIED" if key == T02 else "APPROVED"
        phrase = ("RET " if key == T02 else "ONAY ") + digest([card, nonce])[:8]
        local = dict(requestId=pending["requestId"], requestDigest=pending["requestDigest"],
                     approverId="local-pilot-operator", decision=decision)
        channel = "synthetic-test-tty" if self.run.startswith("unit-") else "local-tty"
        require(digest(decode(read(self.d / (key + "-decision.json")))) == digest(local)
                and digest(answer) == digest(dict(**local, run=self.run, operationKey=key,
                    channel=channel, waitingHash=whash, cardDigest=digest(card),
                    responseDigest=digest([card, nonce, phrase]),
                    shownAt=answer["shownAt"], chosenAt=answer["chosenAt"])), "answer binding")
        require(sha(raw) == self.boundary["answerHashes"][key], "answer digest")
        self.take("choice", dict(key=key, answerHash=sha(raw), decision=decision))
        require(receipt_at <= timestamp(answer["shownAt"]) <= timestamp(answer["chosenAt"]) <=
                timestamp(self.rows[self.index - 1]["at"]) < timestamp(pending["expiresAt"]),
                "choice window")
        self.child("reject" if key == T02 else "approve", key)
        registered = self.boundary["localTimes"][key]
        local = decode(read(self.e / ("decision-" + key + ".json")))
        require(local["registeredAt"] == registered and local["answerHash"] == sha(raw)
                and local["key"] == key and local["decision"] == decision
                and timestamp(self.rows[self.index - 1]["at"]) <= timestamp(registered) <
                timestamp(pending["expiresAt"]), "persisted decision within window")

    def scenario(self, key, execution):
        self.execution = execution
        repeat = execution == "repeat-" + key
        cut = execution == "cut-" + key
        entries, settled = self.entries, self.settled
        self.take("before", dict(requestId=key, entries=entries, **self.shots[settled]))
        self.child("resume", key, replay=repeat or (key == A and not cut), cut=cut)
        if not repeat and not cut and key in (*WRITERS, A):
            self.child("status", key)
        self.take("after", dict(entries=self.entries, **self.shots[self.settled]))
        self.execution = None
        self.outcomes[execution] = dict(handler=self.entries-entries, commits=self.settled-settled)
        if not repeat and not cut:
            self.take("marker", dict(executionId=execution, path="/next" if key in WRITERS else "/review",
                                     requestId=key))

    def change(self):
        changed = decode(read(self.d / (T05 + "-changed.json")))
        original = self.inputs[T05]
        require(changed == self.cases["changed"] and changed["request"] != original["request"]
                and changed == {**original, "request": changed["request"]}, "T05 change scope")
        self.take("changed", dict(key=T05, originalDigest=digest(original), changedDigest=digest(changed)))

    def expiry(self):
        exp = self.take("expired")
        created = self.cards[T11]["createdAt"]
        expiry = self.pending[T11]["expiresAt"]
        self.elapsed = exp["elapsedMs"]
        self.observed_expiry = timestamp(exp["observedAt"])
        require(type(self.elapsed) is int and self.elapsed >= 300000, "monotonic elapsed time")
        wait = decode(read(self.e / "expiry-wait.json"))
        require(digest(decode(read(self.e / "expired.json"))) == digest(exp) and
                wait == {"key": T11, "createdAt": created, "expiresAt": expiry,
                         "taskExpiresAt": self.task["expiresAt"], "from": wait["from"]} and
                timestamp(self.boundary["localTimes"][T11]) <= timestamp(wait["from"]) <=
                self.observed_expiry, "expiry evidence")
        require(digest(exp) == digest(dict(key=T11, createdAt=created, expiresAt=expiry,
                taskExpiresAt=self.task["expiresAt"], observedAt=exp["observedAt"], elapsedMs=self.elapsed)),
                "T11 original window")
        require(timestamp(created) + timedelta(seconds=300) == timestamp(expiry) <=
                self.observed_expiry <= timestamp(self.rows[self.index - 1]["at"]) <
                timestamp(self.task["expiresAt"]), "T11 time bounds")


def verify_trace(d, e, workflow, run):
    require(re.fullmatch(r"(?:evidence-[0-9a-f]{12}|unit-[A-Za-z0-9_-]+)", run)
            and d.parent.parent.name == run and e.parent == d.parent, "trace invocation")
    r = Reader(d, e, run)
    nexts = [int(key in WRITERS) for key in CLI_ORDER]
    require(digest(workflow) == digest(dict(executions=list("1234567"),
            review=[1-n for n in nexts], next=nexts)), "workflow summary")
    r.ready("driver")
    r.offer(T11)
    r.offer(T02)
    r.scenario(T02, "1")
    r.scenario(T02, "repeat-" + T02)
    r.offer(T05)
    r.change()
    r.scenario(T05, "2")
    r.offer(A)
    r.scenario(A, "cut-" + A)
    r.offer(B)
    r.scenario(B, "3")
    r.scenario(A, "4")
    r.offer(X)
    r.scenario(X, "5")
    r.scenario(X, "repeat-" + X)
    r.offer(Y)
    r.scenario(Y, "6")
    r.scenario(Y, "repeat-" + Y)
    r.expiry()
    r.scenario(T11, "7")
    r.take("complete", dict(boundaryHash=sha(read(e / "boundary.json"))))
    require(r.index == len(r.rows) and (r.held, r.settled, r.entries) == (1, 3, 4), "trace totals")
    return dict(events=r.index, node=r.node, gateway=SPEC["gateway"], observedModules=27,
                handlerEntries=r.entries, crmInsertCalls=r.settled, proofInsertCalls=r.settled,
                commitReturns=r.settled, expiryElapsedMs=r.elapsed, scenarios=r.outcomes)
