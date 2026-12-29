// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/e2ee-mls", name: "createMlsMessagingProvider" },
];
function inspect(input, { absent, unknown }) {
  function mls(r) {
    r.methods(
      "authenticationService",
      "issueDeviceCredential",
      "sameIdentity",
      "validateDeviceCredential",
    );
    r.callback("now", true);
    r.callback("randomId", true);
  }
  mls(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "e2ee-mls diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
