// Opens one page in a headless Chromium and prints what the browser saw:
// the HTTP status, the page title, and the TLS details Chromium reports.
//   node browser.cjs URL [SPKI-HASH] [SCREENSHOT.png]
// SPKI-HASH (base64 SHA-256 of a public key) is passed to Chromium as
// --ignore-certificate-errors-spki-list: this one browser process accepts a
// certificate chain that contains that key. Nothing outside the process
// changes: no keychain, no trust setting, and the profile is a temporary
// folder that Playwright deletes. Needs Playwright (npm install -g
// playwright, then npx playwright install chromium); CHROME may name the
// browser executable.
const { chromium } = require('playwright');

(async () => {
  const [url, spki, png] = process.argv.slice(2);
  const args = spki ? [`--ignore-certificate-errors-spki-list=${spki}`] : [];
  const browser = await chromium.launch({
    args,
    executablePath: process.env.CHROME || undefined,
  });
  console.log(`browser: ${browser.version()}`);
  console.log(`flags: ${args.length ? args.join(' ') : '(none)'}`);
  const page = await browser.newPage({ viewport: { width: 760, height: 420 } });
  try {
    const reply = await page.goto(url);
    const tls = await reply.securityDetails();
    console.log(`status: ${reply.status()}`);
    console.log(`title: ${await page.title()}`);
    if (tls) {
      console.log(`protocol: ${tls.protocol}`);
      console.log(`subject: ${tls.subjectName}`);
      console.log(`issuer: ${tls.issuer}`);
    }
    if (png) {
      await page.screenshot({ path: png });
      console.log(`screenshot: ${png.split('/').pop()}`);
    }
  } catch (e) {
    console.log(`error: ${e.message.split('\n')[0]}`);
    process.exitCode = 2;
  }
  await browser.close();
})();
