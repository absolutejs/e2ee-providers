// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/e2ee-webcrypto",
    name: "createWebCryptoEnvelopeProvider",
  },
  {
    from: "@absolutejs/e2ee-webcrypto",
    name: "generateWebCryptoRecipientKeyPair",
  },
];
function inspect(input, { absent, unknown }) {
  function webcrypto(r) {
    if (r.api === "generateWebCryptoRecipientKeyPair") {
      const v = arg(r, 0);
      if (v !== absent)
        validate(
          r,
          v,
          "a boolean extractable flag",
          (v) => typeof v === "boolean",
        );
      if (r.prod && v === true)
        r.warnings.add("Review production private key export permissions");
    } else flag(r, "allowExtractablePrivateKeys");
  }
  function arg(r, index, key) {
    return r.call.argumentLiteral
      ? r.call.argumentLiteral(index, key)
      : unknown;
  }
  function validate(r, v, label, valid) {
    if (v === unknown) r.pending.add(label);
    else if (!valid(v)) r.errors.add("Provide " + label);
  }
  function flag(r, key, optional = true) {
    if (optional && r.get(key) === absent) return;
    validate(r, r.get(key), "a boolean " + key, (v) => typeof v === "boolean");
  }
  webcrypto(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "e2ee-webcrypto diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
