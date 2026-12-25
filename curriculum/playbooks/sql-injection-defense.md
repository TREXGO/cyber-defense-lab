# Defense Playbook: SQL Injection

Concept: user input treated as SQL code instead of data.

## Start-to-end defense
1. Parameterized queries/prepared statements everywhere — never string-format SQL.
2. ORM safely; allowlist sort/column names (cannot be parameters).
3. Least-privilege DB account; no admin rights for web app.
4. Input validation as second layer; generic error messages.
5. WAF/logging as detection layer, not primary fix.

## Defensive code
```python
# BAD pattern to remove: f"SELECT * FROM users WHERE id={uid}"
# GOOD: parameter binding
cur.execute("SELECT id,name FROM users WHERE id=%s", (uid,))
```
```js
// Node pg
await pool.query('SELECT id,name FROM users WHERE id=$1',[uid]);
```
## Verify
Code-review grep for SQL string concatenation; unit test with quote characters in input on local dev DB returns no error/leak.
## Quiz
1. Why do parameters stop injection? 2. What cannot be parameterized? 3. Why least-privilege DB user?
