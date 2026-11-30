# Set up MTA-STS with a Cloudflare Worker

This walkthrough uses `pretendco.com` as a fictional customer domain and
`mail.pretendco.com` as its fictional incoming MX hostname. Replace both with
verified values for the real domain. A main website is optional.

MTA-STS tells supporting sending mail servers which receiving MX hosts are allowed
and whether they must use authenticated TLS. The policy is public. It contains no
mailbox passwords, API tokens, or private keys.

## 1. Verify prerequisites

- Keep the domain registered with its current registrar if required by its mail provider.
- Obtain permission to manage the domain's DNS and publish a public policy.
- Confirm every incoming MX hostname with the mail provider. An IMAP, webmail, or
  outgoing submission hostname may differ from the incoming MX hostname.
- Confirm the provider supports STARTTLS on TCP port 25 with trusted certificates
  matching every published receiving MX hostname.
- Identify a working mailbox or TLS reporting service to receive TLS-RPT reports.
- Save the current DNS records and any existing policy, Worker code, custom domains,
  and routes for rollback.

Read the current records from a terminal:

```sh
dig +short MX pretendco.com
dig +short TXT _mta-sts.pretendco.com
dig +short TXT _smtp._tls.pretendco.com
```

If an existing MTA-STS policy is already enforced, preserve its MX list, mode, and
cache lifetime during a hosting migration. The testing-mode example below is for
a new deployment.

## 2. Prepare Cloudflare DNS

A Worker Custom Domain requires an active Cloudflare zone.

If DNS is currently hosted elsewhere:

1. Add the domain to Cloudflare and review its discovered DNS records.
2. Compare every record against the old provider. Scans can miss DKIM selectors,
   verification records, and custom subdomains.
3. Preserve MX, SPF, DKIM, DMARC, TLS-RPT, and other service records exactly. Keep
   mail-related A/AAAA/CNAME records DNS only. Preserve existing web proxy behavior
   unless a separate change is intended.
4. Check existing DNSSEC/DS configuration and follow Cloudflare's documented
   migration procedure before changing nameservers. A stale DS record can break
   resolution.
5. Change nameservers at the registrar to the exact pair Cloudflare assigns.
6. Wait for Cloudflare to show the zone as active.
7. Verify external incoming and outgoing email and existing services.

Changing nameservers changes DNS hosting. Registration and mail hosting can remain
with their existing providers. Preserve the old zone and nameservers as a recovery
option. Nameserver rollback is subject to DNS caching.

## 3. Test the receiving mail servers

Run this for **each actual MX hostname**, from a network permitted to connect to
outbound TCP port 25:

```sh
openssl s_client \
  -starttls smtp \
  -connect mail.pretendco.com:25 \
  -servername mail.pretendco.com \
  -verify_hostname mail.pretendco.com \
  -verify_return_error </dev/null
```

Look for successful verification and a certificate matching the MX hostname.
An expiry date on a certificate stored by Certbot does not establish which
certificate the running SMTP service presents. Confirm automatic renewal and
certificate deployment/reload as well.

A connection timeout may reflect network filtering or SMTP source restrictions.
Investigate it before enforcement. A certificate hostname mismatch requires a
provider/server correction. A successful test on ports 443, 465, or 993 does not
verify incoming SMTP on port 25.

For MX hosts with multiple addresses, validate all receiving endpoints, including
IPv6 when published. Coordinate with the provider where independent testing is
restricted. MTA-STS policy MX entries match hostnames, not IP addresses.

## 4. Create a Worker

1. In Cloudflare, open **Workers & Pages**.
2. Select **Create application → Start with Hello World!**.
3. Name the Worker `pretendco-mta-sts`.
4. Leave **Protect with Cloudflare Access** unchecked. Sending mail servers need
   unauthenticated access to the policy.
5. Deploy the starter Worker, then open **Edit code**.
6. Replace the code with the following and deploy.

```javascript
const POLICY = [
  "version: STSv1",
  "mode: testing",
  "mx: mail.pretendco.com",
  "max_age: 86400",
  "",
].join("\r\n");

export default {
  fetch(request) {
    const url = new URL(request.url);
    const headers = {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    };

    if (
      url.hostname !== "mta-sts.pretendco.com" ||
      url.pathname !== "/.well-known/mta-sts.txt"
    ) {
      return new Response(null, { status: 404, headers });
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response(null, {
        status: 405,
        headers: { ...headers, Allow: "GET, HEAD" },
      });
    }

    return new Response(request.method === "HEAD" ? null : POLICY, {
      status: 200,
      headers,
    });
  },
};
```

Replace the fictional MX with the exact hostname returned by the domain's MX
records. For multiple MX hosts, add a separate `mx:` line for each. Exclude MX
priority numbers and trailing DNS dots from policy entries.

The hostname check intentionally limits this Worker to its production policy
hostname. Its `workers.dev` address will return 404. Test after attaching the
Custom Domain.

## 5. Attach the custom domain

1. In the Worker, select **Domains → Add Domain**. Some dashboard versions show
   **Settings → Domains & Routes → Add → Custom Domain**.
2. Enter `mta-sts.pretendco.com`.
3. Confirm and allow Cloudflare to create the DNS record and HTTPS certificate.

If an existing DNS record conflicts, record its full configuration before
replacing it. Avoid deleting an existing policy endpoint before the replacement
is ready. Keep the old origin available during the transition.

## 6. Allow automated policy retrieval

In the **pretendco.com zone**, create a **Configuration Rule**:

1. Open **Rules → Overview → Create rule → Configuration Rule**.
2. Name it `MTA-STS policy access`.
3. Choose the custom expression editor and enter:

```text
(http.host eq "mta-sts.pretendco.com" and http.request.uri.path eq "/.well-known/mta-sts.txt")
```

4. Set **Browser Integrity Check → Off** for matching requests.
5. Deploy the rule.

Keep this exception restricted to the policy hostname and path. Browser Integrity
Check can reject automated clients with HTTP 403 / error 1010. Other Access,
challenge, redirect, WAF, or bot rules can also prevent policy retrieval; inspect
those if the endpoint still fails. This exception affects only Browser Integrity
Check.

For a policy belonging to `news.pretendco.com`, use the hostname
`mta-sts.news.pretendco.com` and publish its TXT records at
`_mta-sts.news.pretendco.com` and `_smtp._tls.news.pretendco.com`. Create the
configuration rule in the zone containing those names, normally `pretendco.com`.
Subdomains have their own MTA-STS policy discovery.

## 7. Verify HTTPS before announcing the policy

```sh
curl --fail --show-error --include \
  https://mta-sts.pretendco.com/.well-known/mta-sts.txt

curl --fail --show-error --include \
  -A 'Python-urllib/3.15' \
  https://mta-sts.pretendco.com/.well-known/mta-sts.txt
```

Both must return HTTP 200 with the expected plain-text policy and valid HTTPS.
Run without `-k` or `-L`: certificate errors and redirects need investigation.
A browser-only test can miss automated-client blocks. These two probes are spot
checks; continued monitoring and sender reports provide broader evidence.

## 8. Publish the policy announcement

Add or edit **one** TXT record in Cloudflare DNS:

| Field | Value |
|---|---|
| Type | TXT |
| Name | `_mta-sts` |
| Content | `v=STSv1; id=2026110501` |
| TTL | Auto |

Use a unique ID whenever the policy changes. The example is a version identifier,
not an expiration date. Enter only the TXT value in Content, without a literal
`Content:` prefix. Edit an existing record instead of adding a duplicate.

Verify:

```sh
dig +short TXT _mta-sts.pretendco.com
```

## 9. Publish TLS reporting

Create a real mailbox such as `tls-reports@pretendco.com`, or use your reporting
service's exact instructions. Publish one TXT record:

| Field | Value |
|---|---|
| Type | TXT |
| Name | `_smtp._tls` |
| Content | `v=TLSRPTv1; rua=mailto:tls-reports@pretendco.com` |
| TTL | Auto |

The mailbox must actually accept reports and be monitored or parsed. If using an
external reporting service, verify its supported address and authorization or
onboarding requirements. Avoid collecting confidential message content when only
TLS delivery summaries are needed.

## 10. Review testing results

- Run the domain's checks in DomainPosture and confirm MTA-STS shows testing mode.
- Send legitimate test mail from an outside provider and confirm receipt.
- Review TLS-RPT dates, successful/failed sessions, evaluated policy, MX hosts, and
  failure types. Reports can arrive a day or more later and are not guaranteed
  from each sender or each message.
- Distinguish successful SMTP TLS from proof that a sender evaluated this policy.
- Investigate policy fetch errors, certificate errors, and STARTTLS failures.
- Confirm reports are current and cover the configuration being considered.

No reports is inconclusive. A historical report predating a policy change does
not verify the new policy. Decide when to enforce based on representative traffic,
successful live tests, provider support, and operational readiness.

## 11. Enable enforcement

After validating every receiving MX and reviewing current reports:

1. Save the working Worker code and current TXT ID as a rollback record.
2. Change the policy's `mode: testing` to `mode: enforce`.
3. Keep `max_age: 86400` for the initial rollout (one day).
4. Deploy and repeat both HTTPS retrieval tests.
5. Change the existing `_mta-sts` TXT Content to a new ID, for example
   `v=STSv1; id=2026110502`.
6. Verify the TXT record and rerun DomainPosture checks.
7. Monitor TLS reports, incoming delivery, certificate expiry, and renewal.

Supporting senders can defer mail when an enforced policy fails validation.
Changing a shared Worker constant can affect every domain using that constant;
use explicit per-host policies or a dedicated Worker when rolling out one domain.

## 12. Rollback and maintenance

For a hosting/code problem, restore the saved working endpoint/configuration and
verify HTTPS retrieval. For an enforcement problem, first repair the failing MX,
TLS service, or certificate. If enforcement must be withdrawn, publish a valid
`mode: none` policy and a new TXT ID while keeping HTTPS available. Previously
cached enforcement can remain active until a sender refreshes its policy or the
cached policy expires. Removing the TXT record or deleting the Worker alone is
not an immediate rollback.

`max_age` is the sender's policy cache lifetime, independent of HTTP cache headers.
A one-day `max_age` can leave cached enforcement effective for up to one day after
a change; existing policies with longer lifetimes can take longer. Preserve a
working HTTPS endpoint and certificate throughout removal or migration.

Keep policy MX names synchronized with provider changes. Validate replacement
mail servers before changing DNS. Update the TXT ID with each policy change and
review TLS reports regularly.

## References

- [RFC 8461 — MTA-STS requirements, validation, updates, and removal](https://www.rfc-editor.org/rfc/rfc8461.html)
- [RFC 8460 — SMTP TLS Reporting](https://www.rfc-editor.org/rfc/rfc8460.html)
- [Cloudflare Worker Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)
- [Cloudflare Configuration Rule settings](https://developers.cloudflare.com/rules/configuration-rules/settings/)
- [Cloudflare error 1010 and automated clients](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-1xxx-errors/error-1010/)
