# Who operates a Session Chat conversation?

Research for maintainers, 2026-12-25. Reviewed against `d91d57f`.
Proposed design and tests for Phases 2–7. No deployment, audit, new wire
format or provider selection is implied.

**Decision.** Let a community host a mailbox without asking it to run an
identity service, maintain a directory of members or distribute client code.
Let two clients use separately operated services within one mutually
acceptable policy. Test a single-host deployment first. Offer stronger
separation claims only for configurations where the operators, infrastructure
and evidence justify them.

The most important limitation is visible in the
[proposed receive bundle](../spikes/SEALED_INVITATION_PROVIDER_PROTOCOL.md#trust-reduction-through-signed-receive-bundles).
For a verified address, both the directory and the address attestor can see
the **external subject and the random mailbox deposit identifier**. A mailbox
operator can associate that identifier with deliveries and polling. Combining
those records links a named recipient to traffic without decrypting anything.
Separate processes under the same administrator leave this risk intact.

## Whose needs determine the design?

[Security in a Box](https://securityinabox.org/en/assess-plan/private-communication/)
recommends mapping communication flows and consequences, considering budget
and server administration skills, and rehearsing a communication plan.
The [ICRC's humanitarian messaging study](https://www.icrc.org/sites/default/files/document/file_list/humanitarian-futures-for-messaging-apps.pdf#page=79)
also emphasizes local access constraints, alternatives and minimizing data.
These are planning inputs. The proposed requirements below still need
validation with users and operators.

| Setting | Decisive question | Proposed outcome |
| --- | --- | --- |
| Small civil society group with one volunteer | Who patches or restores the service when that person leaves? | A supported external mailbox is a viable choice. Test operator transfer and replacement before recommending self-hosting. |
| Independent researchers and privacy-conscious individuals | Can we use our own infrastructure without telling a project-run service who is talking? | A directory-free, provider-free invitation path. Disclose all third-party dependencies including DNS, discovery, relays and updates. Verify actual traffic. |
| Organization with external collaborators | Can staff enforce an issuer and network policy without creating an internal contact list for every guest? | Check minimal, fresh proof for one device. Display which identity the other party will learn. Separate staff eligibility from chat approval. |
| Organization requiring transcript capture | Can it archive every message and promise a disposable two-person conversation? | Decline this deployment requirement. Direct the organization to a product designed for managed recording. Never add a silent recording endpoint. |

## What deployed systems teach us

**Matrix and Element.** The [Matrix specification](https://spec.matrix.org/latest/#room-structure)
describes replicated room events and shared room state. The
[matrix.org operator's policy](https://matrix.org/legal/privacy-notice/)
describes membership state and why deletion on one homeserver cannot remove
every copy. This policy applies to that operator. Element's
[classic deployment recovery guide](https://docs.element.io/latest/element-server-suite-classic/administration/backup-and-restore/)
requires consistent backups of the Synapse and authentication databases when
both are present, plus key material needed for continuity. Its
[Pro telemetry guide](https://docs.element.io/latest/element-server-suite-pro/configuring-components/telemetry/)
distinguishes local report collection from automatic transmission.
**Transfer** the explicit recovery dependencies and inspectable diagnostics.
Keep replicated room state and public federation outside the first product.
Test what gets collected locally even when outbound telemetry is off.

**Wire.** Its [federation architecture](https://docs.wire.com/latest/understand/federation/architecture.html)
assigns each resource to a backend, distinguishes its logical domain from
its infrastructure domain and supports allowlisting remote backends. Its
[on-premises legal hold documentation](https://support.wire.com/hc/en-us/articles/360002018278-What-is-legal-hold)
describes recording future interactions including timed messages, participant
notice and guest restrictions. **Transfer** explicit service ownership and
visible policy conflicts. Endpoint recording changes who retains the content
even when links are encrypted. A managed device or human recipient can still
copy text outside Session Chat's control.

**SimpleX.** Its [SMP deployment guide](https://simplex.chat/docs/server.html)
distinguishes a recipient's server selection for new connections from moving
an existing receiving address. It separately controls queue creation and
message sending. **Transfer** the distinction between a provider preference
and a live route, plus the ability to limit resource creation without issuing
every sender a service account. Keep Session Chat's separate acknowledgement
and rotation authorities and its own MLS membership contract.

**Chatmail.** [Independent operators](https://chatmail.at/relays) run a
[documented relay stack](https://chatmail.at/doc/relay/overview.html) with
mail delivery, filtering and expiry jobs. [Delta Chat's metadata guide](https://delta.chat/en/help)
describes visible sender and recipient addresses, message sizes and relay
access to IP addresses. **Transfer** a small operator distribution and
explicit expiry maintenance. A public directory of providers can also
expose who runs infrastructure. Make listing optional and support private
distribution of operator configurations.

## Proposed boundaries

Use the [existing four-layer architecture](../ARCHITECTURE_V2.md#architectural-principle).
A *realm* is a configuration and trust scope selected by a client. The
following are responsibilities and failure boundaries. They need not each
be a separate process in a lab.

| Role | Necessary authority or visible information | Consequence if compromised |
| --- | --- | --- |
| Realm configuration signer | Delegates endpoints, role keys, limits and allowed profiles | Can propose harmful future services. Independent client policy and pins must restrict acceptance. No implicit rights over active sessions. |
| Identity bridge or credential verifier | Learns selected account or claim and request context. Attests a binding to one proposed member. | Can misstate account control. A matching proof still needs explicit host approval, which may be deceived. |
| Address attestor | Binds the complete receiving bundle to the recipient independently of directory storage | False bindings can misdirect first contact. A directory signature alone cannot repair this. |
| Optional directory | Resolves the address and bundle, sees query timing and potentially requester IP | Can deny, replay or show inconsistent results. Require attestation, expiry and continuity checks. |
| Sealed invitation mailbox | Holds fixed-size invitation ciphertext under random identifiers and sees access patterns | Can suppress or correlate invitations. Cannot turn a deposit into a join. |
| Session mailbox and transport | Handle bounded, opaque delivery, retries and route metadata | Can observe traffic or withhold delivery. They receive no roster, provider token, member key or plaintext through these interfaces. |
| Local clients | Hold session keys, verify the applicable policy, approve and commit membership, enforce local retention | An unlocked compromised client can disclose content. Administrative control of that endpoint matters. |

The [MLS architecture](https://www.rfc-editor.org/rfc/rfc9750.html#section-8.4)
distinguishes authentication and delivery service compromise. Test these
failures separately. An unavailable mailbox can interrupt delivery even
when both clients authenticate correctly. An untrustworthy issuer can make
an incorrect account look convincing even if delivery is flawless.

### What “open” should mean

Publish versioned role contracts, explicit limits, client compatibility
fixtures, negative tests and an operator conformance suite. Prove
substitutability by replacing **one mailbox** with a separately implemented
test provider while leaving admission, MLS and the other roles unchanged.
Test a second client implementation against the same fixtures before
claiming interoperability. A community can run one service without joining
a global federation. Never let an invitation install provider code.

For each new session, intersect local requirements, applicable organization
policy, the invitation's allowed choices and reviewed provider capabilities.
Reject an empty intersection before contacting a forbidden service. Show the
specific conflict, such as *This invitation requires account sign-in. Your
current profile prohibits contacting that provider.* Preserve
[profile-bound network authority](../adr/0015-bind-transport-adapters-to-versioned-profiles.md)
and [separate mailbox rights](../adr/0010-use-right-specific-mailbox-capabilities.md).
The admin can restrict allowed choices. It cannot approve a member, take a
receiver's rights or cause an existing Private session to retry over Fast.

### Which observers can combine information?

- A **shared ingress or logging team** can join source addresses, times and
  mailbox accesses across otherwise isolated services. Include TLS termination,
  cloud accounts, observability vendors, support access and backups in the
  operator inventory. Unknown independence must stay unknown.
- A **directory and mailbox** can match the public deposit ID exactly for its
  lifetime. Check whether an ostensibly separate mailbox operator can query
  the directory itself. A public lookup may allow the same match without
  collusion. Avoid this mapping entirely when an authenticated private
  handoff suffices. Document the remaining risk for addressed contact.
- [Oblivious HTTP](https://www.rfc-editor.org/rfc/rfc9458.html#section-6)
  is worth testing for stateless lookups with independent relay and gateway
  operators. A repeated mailbox identifier remains linkable at the service.
  Do not infer cover traffic, resistance to timing analysis or private
  polling from a successful lookup test.
- Bound unauthenticated work, queue depth, lifetime deposits, expiry and
  retry cost first. If evaluating [Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html),
  measure issuer dependence, partitioning by configuration, exclusion of
  less common devices and issuance/redemption correlation. A stamp can
  authorize a bounded deposit only. Test whether legitimate users still
  lose their entire invitation window when quotas fill.

## Implementation order and evidence

Follow the [portable hosting proposal](../spikes/client-vault-portable-hosting/proposals/portable-realm-hosting.md)
with the following proposed decision points. The project requires
[additional durability evidence](../ROADMAP_V2.md#phase-3-rendezvous-and-fast-delivery)
before advancing beyond the laboratory.

1. **One-host lab.** Start with two clients and one bounded opaque mailbox
   in a digest-pinned Compose deployment. Keep the identity bridge and
   directory off for this test. Give each enabled service separate online
   credentials, a storage budget, expiry and coarse health reporting. Test
   offline Welcome delivery, duplicate deposit, restart, acknowledgement
   loss, clock failure, disk limits and expiry. Never repeat a membership
   change to recover delivery. Add the optional directory and sealed mailbox
   as a separate exercise with competing generation updates and restore.
2. **Replaceable realm.** Pin the realm and its offline signing root through
   authenticated setup or explicit first trust. Test a higher-generation,
   time-bounded signed descriptor chained to the previous version.
   DNS, redirects and a valid TLS certificate alone cannot replace that pin.
   Keep software updates independently authorized. The
   [Update Framework](https://theupdateframework.github.io/specification/latest/)
   provides a comparison for software signing roles, version and freshness
   checks. It does not supply client storage rollback resistance.
3. **Recovery drill.** Restore onto a clean host. Before serving traffic,
   reconcile generations against independent freshness evidence, suppress
   expired objects and verify deduplication, quota and acknowledgement
   state. Require authenticated member action for active route changes.
   Exercise a client offline through the entire cutover. If continuity
   cannot be established, stop, explain possible undelivered mail and require
   explicit trust reset or fresh contact. Revoke old operational access
   during staff changes. Loss of the root requires a new trust decision.
4. **Split operators.** Reuse the same protocol with independently controlled
   deployments. Simulate one unavailable role and a shared logging provider.
   Verify the metadata disclosures still match measured observations.
   Downgrade the claim if operators share control or the user population is
   too small to support the asserted privacy benefit. Preserve the selected
   profile or fail closed during outages.

### Release evidence to request

Use [existing L0–L6 scenarios](../plans/REAL_WORLD_E2E_TESTING.md#canonical-scenario-catalog)
with synthetic identities. Retain sanitized results, never raw secrets or
participant traces in shared evidence.

| Question | Evidence needed |
| --- | --- |
| Is a provider replaceable? | Repeat identical positive and negative fixtures before and after replacement. Report version skew, privilege errors, operator steps, downtime and lost opaque deliveries. |
| Who learns what? | Compare expected and observed fields at each role, proxy, database, backup, support export and network boundary. Test combined views. Reject forbidden data and undeclared outbound requests. |
| Can a small group operate it? | A second administrator installs, updates, rotates credentials, restores and hands off without developer help. Record prerequisites, time, recurring cost and mistakes. |
| Will someone use it safely? | Ask a coordinator and guest to explain account disclosure, active operator, recording limits and outage behavior. Test a policy conflict without live sensitive material. Stop if the UI implies guaranteed deletion or hides a provider change. |

**Limits.** Primary documentation establishes published designs. The
comparisons and proposed tests are engineering judgments. The repository
index lagged this checkout, so the relevant contracts were read directly.
No independent implementation, hosted-service measurements, user interviews,
operator audits or evidence of non-collusion were produced here.
