const siteNotice = document.querySelector('#site-status')

if (siteNotice) {
  siteNotice.textContent = 'SITE ALTERADO: script substituido pelo upload de demonstracao.'
  siteNotice.classList.add('modified')
  document.documentElement.dataset.demoTampered = 'true'
}
