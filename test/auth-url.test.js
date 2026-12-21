const test = require("node:test");
const assert = require("node:assert/strict");
const { authorizationUrl, validateUiLocales, validatePrompt } = require("../auth-url");

test("accepts ordered BCP 47 locale preferences", () => {
  assert.equal(validateUiLocales("fr-CA fr en"), "fr-CA fr en");
  assert.equal(validateUiLocales("ar"), "ar");
  assert.equal(validateUiLocales("zz-ZZ"), "zz-ZZ");
});

test("rejects malformed and oversized locale preferences", () => {
  assert.equal(validateUiLocales("fr_CA"), null);
  assert.equal(validateUiLocales("en-1"), null);
  assert.equal(validateUiLocales("fr<script>"), null);
  assert.equal(validateUiLocales("a".repeat(257)), null);
  assert.equal(validateUiLocales("en ar ur id tr fr ru de es it pt"), null);
  assert.equal(validateUiLocales("en\tar"), null);
  assert.equal(validateUiLocales("en\nar"), null);
  assert.equal(validateUiLocales("en\rar"), null);
});

test("adds ui_locales only when supplied", () => {
  const client = { authorizeURL: (params) => new URLSearchParams(params).toString() };
  const options = { callbackUrl: "http://localhost:3005/callback", scope: "openid", state: "state" };

  assert.match(authorizationUrl(client, options, "fr-CA fr en"), /ui_locales=fr-CA\+fr\+en/);
  assert.doesNotMatch(authorizationUrl(client, options), /ui_locales=/);
  assert.doesNotMatch(authorizationUrl(client, options), /prompt=/);
  const forcedLogin = new URLSearchParams(authorizationUrl(client, { ...options, prompt: "login" }, "ar"));
  assert.equal(forcedLogin.get("prompt"), "login");
  assert.equal(forcedLogin.get("ui_locales"), "ar");
});

test("validates OIDC prompts and combinations", () => {
  for (const prompt of ["login", "consent", "none", "login consent", "consent login"]) {
    assert.equal(validatePrompt(prompt), prompt);
  }
  assert.equal(validatePrompt(undefined), undefined);
  assert.equal(validatePrompt(""), undefined);
  assert.equal(validatePrompt(" consent  login consent "), "consent login");
  for (const prompt of ["none login", "consent none", "select_account", "select_account consent", "LOGIN", "create", " ", "login\tconsent", ["login"], { value: "consent" }]) {
    assert.equal(validatePrompt(prompt), null);
  }
});
