# Defense Playbook: Cross-Site Scripting (XSS)

Concept: attacker script runs in victim browser via unescaped output.

## Start-to-end defense
1. Context-aware output encoding (framework auto-escape ON).
2. Never insert raw HTML from users; sanitize rich text with vetted library (e.g. DOMPurify) if unavoidable.
3. Content-Security-Policy header; HttpOnly+Secure+SameSite cookies.
4. Validate input types/lengths as second layer.

## Defensive code
```python
import html
safe=html.escape(user_text)  # for HTML text context
```
```js
// Prefer textContent over innerHTML
document.getElementById('name').textContent=userText;
```
Security headers (example):
```
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax
```
## Verify
Local test: submit `<b>test</b>` in own dev app; it displays as text, not bold/script.
## Quiz
1. Encoding vs validation difference? 2. Why HttpOnly cookies? 3. What does CSP add if encoding missed?
