# Where Session Chat is going

Status: draft for the project owner. Not in force until accepted.

Date: 2026-12-28

## In one sentence

Anyone can post a contact card, anyone else can use it to start a private,
disposable chat, and neither has to trust the mailboxes in between.

## What makes it different

**The parts can be swapped.** The encryption, the contact card and the rules
for joining stay the same. The network, the mailbox, the client and the way a
card is checked can each be replaced. A person can host their own mailbox, use
one that somebody else runs, or write their own client.

**Two people can use different mailboxes in the same chat.** One can receive
through SimpleX while the other receives through Nostr. If that works, the
parts really are swappable. If it does not, the claim is not true yet.

**Starting takes one thing, passed one way.** There is no private invitation,
second channel or code to compare. Those may exist as extras.

**More than one source can vouch for a card.** This is where trust authorities
fit. A website alone could swap a card and read the chat. A second source, such
as a press group's signed list, makes that much harder.

## Who it is for

Anyone who wants a private chat that ends. We picture two cases first because
they are demanding:

- A stranger writes to a journalist who posted a card, and stays unnamed.
- An outside agency posts a card so that a whistleblower can talk with it.

In both, one side is known and checked and the other side is not named.

## What it is not

- A way to file reports or send documents
- A service we run that people must sign up to
- A directory of people, or a permanent contact list

## What we may say

| Say | Do not say |
| --- | --- |
| Mailboxes cannot read the chat | No server has to be trusted. A website that swaps its card could read it. |
| Your app connects through Tor and does not send your network address to the other person or the mailbox. A host who runs the website may match it by time if you opened that website in an ordinary browser | You are anonymous |
| Your app erases its copy when the chat ends | The chat is gone everywhere |
| This card is vouched for by news.example and by a named list | This is a real journalist |

What an operator can see, and whether it deletes on time, depends on the
operator. Another person's client can always keep a copy.

## What happens next

1. Build [public card chat](plans/PUBLIC_CARD_CHAT.md) over Tor with SimpleX
   and Nostr as the first two mailboxes.
2. Write down what each one teaches us in [mailbox lessons](MAILBOX_LESSONS.md).
3. Ask a few journalists and agencies whether they would post a card. Do this
   while the first test is being built, not after everything is finished.
4. Use the lessons to decide whether our own mailbox protocol is worth building
   and what it should do better.

GitHub invitations, wallets and credentials wait. A mixnet may come later as a
slower choice. Work on independent clients and hosting continues, because it is
the point of the project.

## Decided and proposed

**Decided by the owner on 2026-12-28.** Secure disposable chat for anyone. One
side may stay unnamed while the other is checked. Trust authorities stay in
scope. Starting a chat must not need several channels. Use networks other
people already run. Start with SimpleX and Nostr, keep a list of lessons, and
design our own mailbox later.

**Proposed here.** Tor for every connection, the contact card, the website,
full address and signed list as ways to check a card, the wording table and the order of work.
