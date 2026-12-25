# Session Chat site copy

Generated from the production Astro build by `npm run dump:copy`. Edit the Astro source, not this file.

## Current implementation claims

<!-- current-claim:durable_authorization=implemented_laboratory -->
<!-- current-claim:fast_v1_delivery=implemented_experimental -->
<!-- current-claim:hpke_join=implemented_laboratory -->

## Global navigation

Session Chat
Overview
Architecture
Security
Project
Search Ctrl K
GitHub

## Command palette

Search Session Chat Close
Session Chat Temporary conversations for two people Overview
How it works Session flow, invitations and approval Overview
Before you try it Test messages, IP addresses and timing Overview
Who holds the keys? Devices, invitations and message delivery Architecture
Joining a session Device checks, HPKE and MLS keys Architecture
Mailbox permissions Who can send, receive and delete messages Architecture
Crate map Rust workspace and protocol components Architecture
What’s protected? Encryption and its limits Security
Test results Device approval, SQLCipher and FastV1 Security
What could go wrong? Threats and design requirements Security
Privacy limits What people and network services can see Security
Try terminal chat Download test builds and read the guide Project
Roadmap Desktop client and release plans Project
Contribute Review the source on GitHub Project
No results. Try “security” or “flow”.
↑↓ Move ↵ Open Esc Close

## Global footer

Session Chat
Architecture
Security
Project
GitHub ↗
MIT · Experimental

## Page: Overview

Route: `/session-chat/`

Page title: Session Chat · Encrypted terminal chat for two

Meta description: Try an experimental, end-to-end encrypted chat for two in your terminal. No account required.

RC10 Experimental build
# Two people. One session.
Invite one person to an encrypted chat in your terminal. Talk for up to 30 minutes without creating an account.
Try terminal chat
How it works
Use test messages only.
See privacy limits
## No accounts
No phone number, email address or profile required.
## Invite only
The invitation lets someone ask to join. You decide whether to let them in.
## End-to-end encrypted
Your computer encrypts each message. Your guest’s computer decrypts it.
Terminal chat
## How it works
Run the test build on two computers. One person hosts and the other joins.
Explore the architecture →
01 Send a private invitation
Press H to host and type /show to find the file. Send it privately to your guest within five minutes.
02 Open the invitation
Your guest presses J, enters the file path and reviews the invitation offline. Type /join to connect or press Enter to cancel.
03 Compare codes
Compare the codes over a separate channel you trust. Type /verify to see the code again. Matching codes alone can’t tell you who’s on the other end.
04 Approve or reject the request
If the codes match and you trust your guest, type /approve within 60 seconds. Otherwise, type /reject.
05 Start chatting
Once you see “Connected”, type a message and press Enter. You both need to stay online.
06 End the chat
Type /quit to leave early. Closing the chat won’t erase saved messages.
Privacy limits
## Before you try it
Keep sensitive information out of test chats. Public Iroh services may see your IP address and when you connect. Messages can remain visible in both terminals.
See what encryption protects →

## Page: Architecture

Route: `/session-chat/architecture/`

Page title: Architecture · Session Chat

Meta description: How devices handle invitations, manage encryption keys and exchange messages.

Architecture
# Who holds the keys?
The two computers keep the encryption keys. The host decides who joins. A service that delivers messages can’t add someone to the chat.
Joining
Mailbox permissions
Rust crates
## Inside a session
The design separates three jobs so each service gets only the permissions it needs.
On each computer
### Session Chat
Messaging Layer Security (MLS) manages group membership and encrypts messages.
01 / Access
### Admission
The guest proves they have the invitation. The request identifies the device that wants to join.
`Verify the request`
02 / Storage
### Rendezvous mailbox
The local test mailbox holds one encrypted Welcome message for the approved guest.
`Store the Welcome`
03 / Network
### Message delivery
Local tests simulate delivery failures. The experimental FastV1 mode uses Iroh while both devices are online.
`Send encrypted data`
## Joining a session
The guest sends an MLS KeyPackage, a bundle of public keys and credentials. Every step must use that same bundle.
- 01 / Parse
### Check the request format
Reject oversized, malformed or expired requests and those with the wrong version, encoding or context.
Owner `session-protocol`
- 02 / Verify
### Verify the invitation and device
Hybrid Public Key Encryption (HPKE) protects the request. The host’s computer checks the invitation, challenge and KeyPackage and rejects reused proofs.
Owner `admission-capability`
- 03 / Decide
### Ask the host
The host compares codes and accepts or rejects the request. Approval alone doesn’t add the guest.
Interface `session-admission`
- 04 / Commit
### Add the approved device
MLS uses the approved KeyPackage once and creates an encrypted Welcome message for that device.
Owner `session-crypto-mls`
- 05 / Deliver
### Retry delivery after a restart
In lab tests, SQLCipher saves the decision, used invitation, replay record, MLS state and outgoing Welcome together. After a restart, delivery can resume without adding the guest twice.
Test environment `SQLCipher lab`
## Mailbox permissions
Each key has one job. Knowing a message ID doesn’t give anyone permission to delete it.
Deposit — Send one encrypted envelope to the mailbox.
Cannot read, acknowledge, or rotate.
Receive — Read a limited batch of envelopes from one mailbox.
Cannot deposit, delete, or rotate.
Acknowledge — Confirm receipt or delete the specified delivery.
Cannot receive new objects or rotate.
Rotate — Change which keys can access a reusable mailbox.
Kept separate from delivery.
## Rust crate map
Find the Rust packages behind each part of the prototype.
Invitations and messages — `session-protocol` · `session-core`
implemented in memory
Admission — `session-admission` · `admission-capability` · `session-crypto-hpke`
invitation only
Group security — `session-crypto` · `session-crypto-mls`
two devices
Delivery — `session-transport` · `transport-memory` · `transport-iroh`
experimental connected FastV1
Storage — `session-inviter-transaction` · `session-storage` · `storage-sqlcipher`
lab tests only
Command-line client — `sessionctl`
integration tests
Read the architecture guide ↗

## Page: Security

Route: `/session-chat/security/`

Page title: Security model · Session Chat

Meta description: What Session Chat tests cover and what other people or network services can still see.

Security
# What’s protected?
Use test messages only. Session Chat encrypts messages, but people can save copies and network services may see when you connect.
Test results
Threats
Privacy limits
## Test results
Tests cover specific parts of the prototype. The full product still needs an independent security review.
Invitation checks — The prototype rejects malformed, oversized, expired or mismatched requests before changing the session.
Tested
Device approval — Each encrypted join request matches one invitation and one device’s keys. The host compares codes and decides. Automated tests simulate approval.
Tested
Encrypted messages — In-memory tests cover two-way chat, key changes, device removal and messages that repeat or arrive out of order.
Tested
Delivery failures — Local tests check mailbox permissions when messages go missing, arrive late, expire or arrive twice.
Tested
Saving approvals — SQLCipher tests recover the approval and session state together after a restart. Protecting stored keys, detecting a restored older session and securely deleting data remain open problems.
Lab only
Desktop app — The planned macOS, Windows and Linux apps still need key storage, safe invitation links, installers and updates.
Required, not built
Online delivery — FastV1 uses Iroh while both devices are online. It offers no offline mailbox, anonymity or network isolation.
Experimental
Identity checks — GitHub account checks and portable credentials are planned. The current prototype uses invitations.
Planned
## What could go wrong?
The design treats incoming data as untrusted, even when it comes from a known service or local storage.
### Possible risks
- A guest shares an invitation or saves messages.
- A relay operator monitors connections.
- Someone intercepts, delays, duplicates or changes traffic.
- An attacker tampers with a build or update.
- A valid account gives a misleading impression of trust.
### Design requirements
- Reject invalid, expired or reused requests.
- Limit storage, queues, retries and processing time.
- Keep message text, secrets and personal identifiers out of delivery records and logs.
- If the planned Private mode can’t connect, stop instead of switching to a less private connection.
- Describe only the protections that tests support.
## Privacy limits
Encryption covers the content of messages. Both devices and the network can still reveal information.
Who can see your connection?
The other person may learn your IP address. A relay may see which devices connect, when they connect and how much data they exchange.
Who can read your messages?
Someone can copy messages or take screenshots. Malware on an unlocked computer can read what you see. Closing the chat can’t erase those copies.
See the project roadmap →
Review the evidence
The audit brief links each claim to its tests and lists what’s still missing.
Read the audit brief ↗

## Page: Project

Route: `/session-chat/project/`

Page title: Project status · Session Chat

Meta description: Download the RC10 terminal chat test build, follow the setup guide and see what’s planned.

Project
# Try terminal chat
You’ll need two computers and a person you trust. Use test messages only. Public network services may see your IP address and when you connect.
Test builds
Roadmap
Contribute
## RC10 test builds
Choose the same tool on both computers. Each person downloads the version for their operating system.
See earlier Mac/Linux results for RC9.
### Terminal chat
Choose `sessionctl-chat` to talk. Use `/show` to find the invitation and share it privately. The guest reviews it before typing `/join`. Compare codes independently before approving a trusted guest.
Read the chat guide ↗
### Network delivery test
Choose `sessionctl-fast-adapter` to test how messages travel between computers. Keep the mailbox file private.
Read the delivery guide ↗
Get RC10 test builds ↗
What the local tests cover
The `sessionctl` demo simulates approval, exchanges encrypted messages and checks that a removed guest can’t read later messages. Separate tests cover recovery after a restart.
The
Phase 1 test report
lists the tested revision and remaining limits. Online delivery through `transport-iroh` is experimental.
## Project roadmap
The terminal is our first client. Our goal is for different apps to work together and for people to choose who runs each service.
Phase 1
Protocol prototype — Invitations, two-person encryption, invalid input, delivery failures and restart tests passed on Linux, macOS and Windows.
complete
Current work
First contact — We’re using
29 scenarios
to check who can join, what each person can verify and how a conversation handles interruptions.
in progress
Phase 2
Optional identity checks — Test account checks with simulated GitHub accounts before connecting to GitHub. Keep invitations working without an account.
planned
Phase 3
Message delivery — Add offline mailboxes, direct and relayed delivery, and self-hosting.
planned
Phase 4
Desktop app — Bring text chat, invitation links and controls for saved messages to macOS, Windows and Linux.
planned
Phases 5–6
Privacy and credentials — Test a Private mode and a way to join with portable credentials.
planned experiments
Phase 7
Security review — Test hostile inputs, review dependencies, sign updates and arrange an independent security review.
before release
## How to contribute
Keep changes small. Test what happens when something goes wrong and document what the tests show.
### Before you submit a change
- Read the audit brief and relevant design decisions.
- Run focused tests, then the full suite.
- Test invalid, expired, repeated and unauthorized requests.
Open the repository ↗
### Project scope
- Keep chat to two people and text messages.
- Keep invitations independent of outside accounts.
- Support all three desktop platforms.
- Never silently switch to a less private connection.
