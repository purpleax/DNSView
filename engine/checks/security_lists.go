package checks

// The lists in this file were checked against the vendors' documentation on
// 6 December 2026. Only marks a vendor documents, or that carry the vendor's
// own name, are listed.

// dmarcProcessors maps the domains DMARC reports are sent to, to the service
// that reads them for the domain's owner.
var dmarcProcessors = []vendorRule{
	{"dmarcian", []string{"dmarcian.com", "dmarcian.eu"}},
	{"Valimail", []string{"vali.email"}},
	{"EasyDMARC", []string{"easydmarc.us", "easydmarc.eu", "easydmarc.com", "easydmarc.asia"}},
	{"Red Sift OnDMARC", []string{"ondmarc.com"}},
	{"Agari", []string{"agari.com"}},
	{"Proofpoint Email Fraud Defense", []string{"emaildefense.proofpoint.com"}},
	{"Postmark DMARC", []string{"dmarc.postmarkapp.com", "inbound.postmarkapp.com"}},
	{"Cloudflare DMARC Management", []string{"dmarc-reports.cloudflare.net"}},
	{"URIports", []string{"uriports.com"}},
	{"Mimecast DMARC Analyzer", []string{"dmarcanalyzer.com"}},
	{"Dmarcly", []string{"dmarcly.com"}},
	{"MxToolbox", []string{"dmarc-report.com"}},
	{"Barracuda", []string{"dmarc.barracudanetworks.com"}},
}

// identityHosts maps the domains identity providers have their customers'
// sign-in subdomains alias to. Providers whose custom domains alias to a
// general CDN name (Microsoft Entra, Amazon Cognito) cannot be told this way.
var identityHosts = []vendorRule{
	{"Okta", []string{"okta.com", "oktapreview.com", "okta-emea.com"}},
	{"Auth0", []string{"auth0.com"}},
	{"Descope", []string{"descope.com"}},
	{"Stytch", []string{"stytch.com"}},
	{"IBM Verify", []string{"verify.ibm.com"}},
	{"Ping Identity", []string{"pingone.com", "pingone.eu", "forgerock.io"}},
	{"Clerk", []string{"clerk.services"}},
}

// policyHosts maps the domains a site's content security policy allows, to
// the service the site must be loading from them. Kind is "captcha" for a
// human check, "bots" for bot defence, "identity" for identity checks and
// "reporting" for a service that collects the browser's policy reports.
var policyHosts = []struct {
	Name, Kind string
	Marks      []string
}{
	{"hCaptcha", "captcha", []string{"hcaptcha.com"}},
	{"Google reCAPTCHA", "captcha", []string{"recaptcha.net", "google.com/recaptcha", "gstatic.com/recaptcha"}},
	{"Cloudflare Turnstile", "captcha", []string{"challenges.cloudflare.com"}},
	{"Arkose Labs", "captcha", []string{"arkoselabs.com", "funcaptcha.com"}},
	{"GeeTest", "captcha", []string{"geetest.com"}},
	{"Friendly Captcha", "captcha", []string{"friendlycaptcha.com"}},
	{"MTCaptcha", "captcha", []string{"mtcaptcha.com"}},
	{"DataDome", "bots", []string{"datadome.co", "captcha-delivery.com"}},
	{"HUMAN (PerimeterX)", "bots", []string{"perimeterx.net", "px-cdn.net", "px-cloud.net"}},
	{"Onfido", "identity", []string{"onfido.com"}},
	{"Report URI", "reporting", []string{"report-uri.com"}},
	{"Sentry", "reporting", []string{"sentry.io"}},
	{"URIports", "reporting", []string{"uriports.com"}},
	{"Csper", "reporting", []string{"csper.io"}},
	{"RapidSec", "reporting", []string{"rapidsec.net"}},
}
