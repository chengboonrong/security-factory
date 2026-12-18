"""Load the SQL sketch from research/data-model.md into in-memory SQLite and check its invariants:
every forbidden statement must be rejected, every legal step must be accepted.
Run from the repo root: python3 -I research/benchmarks/experiments/data_model_check.py"""
import re, sqlite3, sys

sql = re.search(r"```sql\n(.*?)```", open("research/data-model.md", encoding="utf-8").read(), re.S).group(1)
db = sqlite3.connect(":memory:")
db.executescript(sql)
x = db.execute

# Legal setup and lifecycle steps: each must be accepted.
legal = [
    "insert into asset values('a','host','h','{}',null,null,3,null,'active',0,0)",
    "insert into rule values('r','1','check','native','t','compliance',3,null,'Apache-2.0',null,'{}')",
    "insert into scope values('s','n','read_only','{}',null,0,null,null)",
    "insert into scope values('sa','n','active','{}','human:a',0,null,null)",
    "insert into audit_run(id,trigger,scope_id,requested_by,status) values('u','scheduled','s','service:x','succeeded')",
    "insert into finding(id,fingerprint,asset_id,rule_id,rule_version,title,severity,confidence,"
    "first_run_id,last_run_id,first_seen,last_seen) values('f','fp','a','r','1','t',3,2,'u','u',0,0)",
    "insert into audit_run(id,trigger,scope_id,requested_by,status) values('ai1','on_demand','s','ai:m','queued')",
    "insert into finding_event(id,finding_id,at,actor,from_state,to_state) values('e1','f',0,'human:a','new','triaged')",
    "update finding set state='triaged' where id='f'",
    "insert into action_request values('q','f','t','{}','ai:m','h',null,'requested',9)",
    "insert into approval values('p','q','human:a','approve','h',x'00',0)",
    "insert into evidence values('h0','a','u','text/plain',1,'agent:x',0,0,0,null)",
    "insert into evidence values('h1','a','u','text/plain',1,'agent:x',0,0,1,'h0')",
    "insert into chain_head values('a',1,'h1',0,x'00')",
    "insert into finding_event(id,finding_id,at,actor,from_state,to_state) values('e2','f',1,'human:a','triaged','pending_verification')",
    "update finding set state='pending_verification' where id='f'",
    "insert into audit_run(id,trigger,scope_id,requested_by,verifies_finding_id,status) values('v','verification','s','service:x','f','succeeded')",
    "insert into finding_event(id,finding_id,at,actor,from_state,to_state,run_id) values('e3','f',2,'service:x','pending_verification','resolved','v')",
    "update finding set state='resolved', verified_by_run_id='v' where id='f'",
]
for stmt in legal:
    try:
        x(stmt)
    except sqlite3.DatabaseError as e:
        sys.exit(f"LEGAL STEP REJECTED: {stmt}\n  {e}")

# A second finding to probe transitions from a non-terminal state.
x("insert into finding(id,fingerprint,asset_id,rule_id,rule_version,title,severity,confidence,"
  "first_run_id,last_run_id,first_seen,last_seen) values('g','fp2','a','r','1','t',3,2,'u','u',0,0)")
# A matching event, so the resolve probes below fail on the run check, not on the event check.
x("insert into finding_event(id,finding_id,at,actor,from_state,to_state) values('eg','g',0,'human:a','new','resolved')")

forbidden = {
    "finding created in a non-new state": ("start as new", "insert into finding(id,fingerprint,asset_id,rule_id,rule_version,title,severity,confidence,"
        "first_run_id,last_run_id,first_seen,last_seen,state) values('z','fpz','a','r','1','t',3,2,'u','u',0,0,'triaged')"),
    "resolve without a run": ("verification run", "update finding set state='resolved' where id='g'"),
    "resolve citing a non-verification run": ("verification run", "update finding set state='resolved', verified_by_run_id='u' where id='g'"),
    "resolve citing another finding's verification run": ("verification run", "update finding set state='resolved', verified_by_run_id='v' where id='g'"),
    "state change with no finding_event": ("finding_event", "update finding set state='suppressed', suppression='{}' where id='g'"),
    "AI event moves a finding to resolved": ("actor NOT LIKE", "insert into finding_event(id,finding_id,at,actor,to_state) values('ex','g',0,'ai:m','resolved')"),
    "AI approves": ("approver LIKE", "insert into approval values('p2','q','ai:m','approve','h',x'00',0)"),
    "approval hash differs from request hash": ("does not match", "insert into approval values('p3','q','human:a','approve','other',x'00',0)"),
    "request changed after creation": ("immutable", "update action_request set params='{\"x\":1}' where id='q'"),
    "approval deleted": ("append-only", "delete from approval"),
    "approval edited": ("append-only", "update approval set decision='reject'"),
    "AI run of a non-on-demand kind": ("on_demand", "insert into audit_run(id,trigger,scope_id,requested_by,status) values('ai2','incident','s','ai:m','queued')"),
    "AI run on an active scope": ("read_only scope", "insert into audit_run(id,trigger,scope_id,requested_by,status) values('ai3','on_demand','sa','ai:m','queued')"),
    "run moved to another scope": ("immutable", "update audit_run set scope_id='sa' where id='ai1'"),
    "scope switched to active": ("immutable", "update scope set mode='active', approved_by='human:a' where id='s'"),
    "active scope without approver": ("approved_by", "insert into scope values('s2','n','active','{}',null,0,null,null)"),
    "evidence chain rewritten": ("append-only", "update evidence set prev_hash='x' where hash='h1'"),
    "evidence deleted": ("append-only", "delete from evidence"),
    "evidence with a wrong predecessor": ("chain broken", "insert into evidence values('h2','a','u','text/plain',1,'agent:x',0,0,2,'h0')"),
    "chain head deleted": ("append-only", "delete from chain_head"),
    "finding history deleted": ("append-only", "delete from finding_event"),
}
for why, (reason, stmt) in forbidden.items():
    try:
        x(stmt)
    except sqlite3.DatabaseError as e:
        if reason not in str(e):
            sys.exit(f"REJECTED FOR THE WRONG REASON: {why}: {e}")
        print(f"rejected ok: {why} ({e})")
        continue
    sys.exit(f"NOT REJECTED: {why}")
print(f"all {len(forbidden)} forbidden statements rejected, {len(legal)} legal steps accepted (SQLite {sqlite3.sqlite_version})")
