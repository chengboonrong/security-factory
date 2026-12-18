"""Load the SQL sketch from research/data-model.md into in-memory SQLite and check its invariants.
Run from the repo root: python3 -I research/benchmarks/experiments/data_model_check.py"""
import re, sqlite3, sys

sql = re.search(r"```sql\n(.*?)```", open("research/data-model.md", encoding="utf-8").read(), re.S).group(1)
db = sqlite3.connect(":memory:")
db.executescript(sql)
x = db.execute
x("insert into asset values('a','host','h','{}',null,null,3,null,'active',0,0)")
x("insert into rule values('r','1','check','native','t','compliance',3,null,'Apache-2.0',null,'{}')")
x("insert into scope values('s','n','read_only','{}',null,0,null,null)")
x("insert into audit_run(id,trigger,scope_id,requested_by,status) values('u','scheduled','s','service:x','succeeded')")
x("insert into finding(id,fingerprint,asset_id,rule_id,rule_version,title,severity,confidence,"
  "first_run_id,last_run_id,first_seen,last_seen) values('f','fp','a','r','1','t',3,2,'u','u',0,0)")
x("insert into action_request values('q','f','t','{}','ai:m','h',null,'requested',9)")
x("insert into finding_event(id,finding_id,at,actor,to_state) values('e1','f',0,'human:a','triaged')")

rejected = {
    "resolve without verification run": "update finding set state='resolved' where id='f'",
    "AI resolves": "insert into finding_event(id,finding_id,at,actor,to_state) values('e','f',0,'ai:m','resolved')",
    "AI approves": "insert into approval values('p','q','ai:m','approve','h',x'00',0)",
    "AI starts a non-on-demand run": "insert into audit_run(id,trigger,scope_id,requested_by,status) values('v','incident','s','ai:m','queued')",
    "active scope without approver": "insert into scope values('s2','n','active','{}',null,0,null,null)",
    "history deleted": "delete from finding_event",
}
for why, stmt in rejected.items():
    try:
        x(stmt)
    except sqlite3.DatabaseError as e:
        print(f"rejected ok: {why} ({e})")
        continue
    sys.exit(f"NOT REJECTED: {why}")
print(f"all {len(rejected)} invariants hold (SQLite {sqlite3.sqlite_version})")
