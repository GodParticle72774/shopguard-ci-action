# ShopGuard Storefront CI Gate

Deterministic GitHub Action that runs on your PR runner (`$0` backend infrastructure) to catch breaking Shopify storefront regressions before they hit production:

1. **Shopify `ScriptTag` (`asyncLoad`) March 1, 2027 Sunset:** Attributes all 38 legacy `asyncLoad` apps (Klaviyo, Loox, Judge.me, Yotpo, Recharge, Rebuy, Gorgias, Bold, etc.), flags active vs. ghost/duplicate scripts, and provides exact Theme App Extension / Web Pixel migration guidance.
2. **LemonSqueezy Checkout March 31, 2027 Sunset:** Flags legacy `lemonsqueezy.com/checkout` URLs before deprecation.
3. **WCAG 2.1 AA & Regression Gate:** Catches missing `alt`, unlabeled buttons/inputs, positive `tabindex`, accessibility overlays, `:focus` outline suppression without `:focus-visible`, and baseline-to-PR structural regressions.
4. **GMC Price / Currency & Misrepresentation Audit:** Detects DOM-vs-JSON-LD price/currency mismatches, Shopify Markets `shop.currency` Liquid bugs, and unfinished template placeholders.
5. **SARIF v2.1.0 + `$GITHUB_STEP_SUMMARY`:** Native GitHub Code Scanning annotations and PR Markdown summary tables.

## Quick Start (Free Single-Repo Tier)

```yaml
name: ShopGuard CI
on: [pull_request]

jobs:
  storefront-gate:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: GodParticle72774/shopguard-ci-action@v1
        with:
          path: "."
          sarif-file: "shopguard-results.sarif"
          fail-on: "high"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: "shopguard-results.sarif"
```

## Pricing & Multi-Store / Agency Matrix Unlock

- **Free Single-Repo Tier (`$0`):** Unlimited PR checks on a single Shopify theme repository or single staging URL — zero key required.
- **Team (`$29/mo`) & Org (`$49/mo`) via Polar.sh Self-Serve:** Unlocks multi-store/agency matrices (`store-targets` > 1 or `matrix-mode: true`), validated either live against Polar.sh (`POST https://api.polar.sh/v1/customer-portal/license-keys/validate` with default `organization_id: f4121c09-d927-4b20-a0cb-bf35d3f4c895`) or 100% offline via signed `ZSS1` Ed25519 license tokens (`secrets.POLAR_LICENSE_KEY`).
- **Upgrade Checkout:** [ShopGuard CI Team ($29/mo)](https://buy.polar.sh/polar_cl_2DyySWmQvYiNVvV6o360T5vN4phk43H6Ui6wY2ZWVCa) | [ShopGuard CI Org ($49/mo)](https://buy.polar.sh/polar_cl_bvDmKzeX4StvPgnLHBBUElquVmM2W5SbQUVIQ0XWbAi)

## License

MIT License. Permissive dependencies only (`beautifulsoup4`, `cryptography`, `requests`).
