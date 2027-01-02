---
title: 'Packaging'
author: Rwx-G
---

# Packaging

What the Debian package is made of, and how a host is run with it. `ci/build_package.py` names every file of the
package and where it goes, and builds it with `dpkg-deb`; `debian/` holds the scripts dpkg runs. The package
installs this file as `/usr/share/doc/vilicus/README.md`.

## Installing

On a Debian 13 host, amd64, as root at a terminal:

```
apt install ./vilicus_<version>.deb
```

It installs `ca-certificates`, whose list says which push servers the Core trusts, and chrony, which takes the place
of `systemd-timesyncd`, makes the users, the data directory `/var/lib/vilicus` and the settings file
`/etc/vilicus/vilicus.toml`, and asks for the time zone of the household to make its instance: the instance key, the
audit key and `core.db`. Then it starts Vilicus. Read what it says of the clock and of the users of the host.

Where the system sees no TPM, or one it cannot use, the command first asks whether to go on without it ("The two
keys" below).

Without a terminal, or when a question is not answered, Vilicus is installed and runs without an instance: it can
hold no household. The command takes its answers from a terminal alone, never from a file, a pipe or debconf:
without one it makes nothing and fails, and with one it waits for as long as it takes. So a tool that installs
packages at a terminal of its own must set `DEBIAN_FRONTEND=noninteractive`: the package then asks nothing. Make the
instance afterwards, as root at a terminal:

```
systemctl stop vilicus.target
vilicus instance create
systemctl start vilicus.target
```

The command replaces nothing: beside an instance key or a `core.db` it changes nothing, names what it found and
says what to do. One that was interrupted is run again: it ends what the first began, or begins again. Beside the
key and the `wrappers.db` of a household that lost its `core.db`, it makes `core.db` alone, once you confirmed it;
put a backup of `core.db` back instead if you have one. It makes nothing beside a key that does not open.

**On a host without a TPM, never change `/etc/machine-id` once the instance is made, and keep a copy of two files away
from the host.** systemd then deletes what opens both keys. Vilicus keeps a second copy on the same disk, and a command brings
the keys back from it, but a lost disk takes both ("The machine id" below).

There is no repository and no automatic upgrade: `apt install` of a newer file upgrades, and keeps the data, the
keys and your changes to the settings. Vilicus is stopped meanwhile, so every member unlocks again. As with any
package of Debian, an upgrade does not start again what you disabled: after `systemctl disable vilicus.target`,
Vilicus stays stopped until you start it.

On a host without a TPM, the first start of a version that has it makes a second copy of the secret the keys are sealed
under, and says so in the journal ("The machine id" below). There is nothing to do for it.

## Setting up a new instance

A new instance belongs to nobody yet. Its setup page, on port 8444, is served to private addresses alone, and opens
with a setup code. Root reads that code with the command below; whoever reads the journal of the Core can read the one
that the Core makes as it starts (see "The code" below). As root:

```
vilicus status
```

It shows the addresses of the page, the SHA-256 fingerprint of its temporary certificate, and the setup code.

1. Open one of the addresses on a device at home. The browser warns of the certificate, which this host made itself.
2. Have the browser show that certificate, and compare its SHA-256 fingerprint with the one of `vilicus status`, all of
   it. Colons and capitals do not matter: Firefox shows it as the command does, and cuts it short until you click it;
   Chrome shows small letters without colons, and a second value, which is of the public key: take the one of the
   certificate. If they differ, another machine answers in the place of this one: do not type the code.
3. Type the setup code. Capitals, spaces and hyphens do not matter.
4. Say what the instance is called, and where the certificate of that name comes from ("The name" below).
5. Give Vilicus the certificate, as the page says, and have the page check the name. The instance then has it, and port
   8444 closes.
6. Make another code with `vilicus bootstrap token`, open `https://<the name>` and type it there.

The code is shown at a terminal alone. Without one, `vilicus bootstrap token` makes a new code and prints it.

Set the instance up soon after you installed it, in one go, and from a device on the host's own network. What the browser
shows and what you type passes through the Gateway: if that process were taken over while the setup lasts, it could make
itself the administrator, and comparing the fingerprint would not show it. The command of step 8 finds out most of that, and not all ("The administrator").

7. Have the browser make your passkey. It is the browser, and the device, you will administer Vilicus with, and no
   private window: Vilicus knows this browser, and no other yet.
8. On the host, at a terminal and with paper at hand, go on at once ("The administrator" below):

```
sudo vilicus bootstrap finish
```

9. Go on in the browser, which says what is next: where Vilicus alerts you ("Alerts" below), and the backup secret, for
   which you need paper again.
10. Add the first member of the household, yourself most likely, in the same browser. The administrator reaches no data of
    anybody, so you get a second account, with a passkey of its own. You need a passphrase, a third sheet of paper for the
    recovery secret, and the phone again. Nothing is stored before the last step: whoever stops there starts again. If the
    administrator cannot sign in, or the first member has a browser of their own, root can let them in ("The first member from
    the host" below).

### The administrator

From the passkey on there is no setup code any more, and nobody can go on with the setup but who signs in with that passkey.
Nothing replaces the passkey before the admin recovery code exists, so make the code at once. You need two windows for it: first a private one, to show that the passkey is yours, and at the end your own
browser, the one you made it with, to sign in. `vilicus bootstrap finish`:

- **starts the Gateway again,** so that one that was taken over while the passkey was made is gone;
- **has you show in a private window that the passkey is yours.** Close every private window, open a new one, go to
  `https://<the name>/check`, use the passkey you made, and type the number that the page shows. A private window has nothing that your
  browser kept from before the Gateway was started again: a page from then could be false, and show you the number of somebody
  else. It is no session, and nobody signs in there. Type what you see in that window, and nothing that a message or a person
  gave you. A guest window does not do: some browsers use no passkey of the device there;
- **shows the admin recovery code** on the terminal of root and nowhere else: not in the browser, a file, the journal or the
  output of the command, which may be a pipe. The code counts once you typed parts of it back from the paper. Keep that
  paper at home, but not beside this host;
- **has you sign in once with the browser you made the passkey with,** after you closed every tab of Vilicus there, opened a new
  one and reloaded it with the browser's own button, with the Shift key held if there is one. The Core then says at the
  terminal whether you did. If you cannot, the browser that is stored beside your passkey may be somebody else's:
  `sudo vilicus admin recover` with the code you just wrote down ends what is stored;
- **leaves the code on that terminal.** What it shows stays in the scrollback of the window, over SSH of the one on
  the device you sit at. Clear it and close the window; the command does not do that for you.

**If the private window offers no passkey,** press Enter alone. It may be that your passkey is kept by one browser alone. **It is
also what you see when the Gateway was somebody else's and stored a passkey of theirs:** the one you have is then not for this
instance, and no window offers it. The command cannot tell which, and first asks you whether the page refused your passkey. If it
did not, look once more where the passkey should be:

- allow the extension of your password manager in private windows, in the settings of the browser, and open a new one;
- use any browser that never opened this instance and has the passkey: that of a phone it is synchronised to, or of another
  computer with the same security key.

If it is offered nowhere, take a security key or the passkey of a phone, which any window can use:

- in the setup, set up a new instance ("A new instance" below). There is no household in it yet, so it costs you minutes;
- when you replace the code or came back, `sudo vilicus admin recover` with the code you have, which is still good.

Type `stop` to end the command for one of these. The last way is not to check it. The command goes on without once you typed a sentence that says so. It then takes the number of
the browser you made the passkey with. If the Gateway was somebody else's before, that number may be theirs, and they would be the
administrator without your seeing it. Every adult is told that it was not checked, and so are you, and `vilicus status` says it
until you ask for another admin recovery code and finish that one with a private window. **No page of Vilicus ever tells you to
go on without the check. If one does, it is false: stop there.**

**If the page says that your passkey is not the administrator's,** take it that somebody put theirs in its place. Answer yes when the
command asks whether the page refused it, whatever its words were. It ends then, makes no code, and says at its next run that this happened. If you only took another passkey by
mistake, run it again. The command also shows when the page last refused a passkey. That alone closes nothing, since anybody who
reaches the instance can cause it: it is you who know whether it was yours. Two other answers say something else: that the
passkey is a member's, which is a mistake if you have one of each and a reason to stop if you have only this one, and that there may
be a copy of the administrator's.

**If you do not sign in at the end,** the code is good, and nothing else goes on: `vilicus status` says since when it waits. Run the
command again, which then asks for that sign-in alone. If the page does not know your browser, come back with the code instead. You
can also go on without the sign-in, by a sentence of its own. Whoever signs in next with that passkey and the browser that is stored
has the role then, so it is for an operator who knows why they cannot sign in now. `vilicus status` says it until the next code. The
command does not offer it while somebody is signed in as the administrator: if you say that it is not you, somebody else has that
session, and only the recovery ends it.

What it does not find: a Gateway that is taken over again after its restart, while the command runs. It can show you a number
that is not yours. The last sign-in shows less than the private window does: a false page that is left in your own browser can
pass it on. The Gateway and your browser also see the backup secret as it is shown. That is why the setup is done soon, in one go.

Without a terminal it does nothing, and says so. A second one that runs at the same time is refused. When it is cut short at any
point, run it again: nothing is stored before you typed the parts of the code, and one that you wrote down until then is good for
nothing.
Its last words say whether the code on your paper is good, opens nothing, or that this is not known and how to find out.

`vilicus status` says at each call, until the setup is finished, that it is not, since when the instance has its administrator, and
what is next. It also shows each passkey of the administrator, when it was registered and when it was last used to sign in, in
the time of the host. Compare that with what you did.

| What happened | What you have | What to do |
|---|---|---|
| The browser, the device or the network failed before the passkey was stored | No administrator; the setup is open | Another code with `vilicus bootstrap token`, and step 7 again. A passkey that stayed on the device is good for nothing: delete it there |
| The answer was lost after the passkey was stored | An administrator, you | Sign in with the same browser, and step 8 |
| The passkey is lost, or the data of the browser is, before the admin recovery code | An instance that nobody can sign in to | A new instance (below) |
| The check page or the login refuses the passkey you made, or `vilicus status` shows a passkey or a sign-in that is not yours | An instance that may be somebody else's | A new instance (below) |
| `vilicus bootstrap finish` was cut short | No admin recovery code, or a good one and a sign-in that is awaited; `vilicus status` says which | The same command again |
| The passkey is lost after the admin recovery code | The code on your paper | `sudo vilicus admin recover` ("The passkey of the administrator is lost" below) |
| The paper with the code is lost, or somebody else read it | A passkey that works | Replace the code ("Another admin recovery code" below) |
| Both are lost | An instance that runs and that nobody can administer | Nothing brings the administrator back |
| `vilicus status` says that the instance has no administrator although its setup ended | A `core.db` that is not the one of the setup | A copy of the whole data directory from after the setup, or a new instance (below) |
| No test notification arrives, or the push server does not answer | The alerts wait, and the setup is not finished | Another server or another test, as often as it takes. There is no way around this step: an alert that reaches nobody is none |
| The browser failed at a later step | The steps before it | Sign in: the page goes on at the first step that is open. A backup secret that you did not type back is good for nothing, and another one is made |

**A new instance.** There is no household in it yet, so nothing is lost:

```
sudo apt purge vilicus
sudo apt install ./vilicus_<version>.deb
sudo vilicus status
```

Browsers that were at the name since the passkey was made go there over HTTPS alone. With the same name, the new instance needs a valid
certificate again before they open it ("HTTPS alone" below).

### The passkey of the administrator is lost

You need the paper with the admin recovery code, root at a terminal of the host, and a device that can make a passkey.

If you can, take a browser, or a profile of one, that never opened this instance. A Gateway that was taken over once can have left a
false page in a browser it served, and a new start of the Gateway does not take that away: such a page could take the token for a
passkey of somebody else, which shows only at step 3. If you have a single browser, use it, close every tab of Vilicus first, and
reload the page once it is open. That ends some of what can be left there, and not all. Take none that a member of the household uses: they
would have to pair it again.

```
sudo vilicus admin recover
```

1. Type the code at the prompt, which does not show it. It is typed there and nowhere else: a page that asks for it is not this
   instance.
2. The command starts the Gateway again and shows the address of a page and a token, which works once, for 15 minutes. Type the token
   into that page, and make the passkey.
3. Run `sudo vilicus bootstrap finish`, use the new passkey in a private window, and type the number that it shows there ("The
   administrator" above). Then the next recovery code is on the terminal. Until this is done the administrator can do nothing.

Once the new passkey is stored, every passkey, device and session the administrator had is over, and every adult of the household is
told. Nothing of a member or of the household becomes readable. A member who is the administrator too keeps their own account as it is.

| What happened | What to do |
|---|---|
| The code was wrong | Again, after the time the command names. It doubles with each wrong code up to five minutes, and nothing locks for good |
| The token is over, or another browser brought it | The command again. It takes the token before back |
| The page had no answer once the passkey was made | It asks again by itself, and says that the passkey is stored only if the Core said so. If it says that it does not know, `vilicus admin recover` again, with the same code |
| `vilicus admin recover` says that the code is right and that no token can be shown | The audit writer does not answer, and no token is given without its entry. `sudo systemctl start vilicus-audit`, then the command again |
| You typed the code after the command, as an argument | It was refused, and it is known: the history of your shell has it, and `sudo` wrote it to the journal. Recover with it now, or replace it (below), and finish at once: then it opens nothing |
| `vilicus bootstrap finish` was cut short, or shows a passkey that is not yours | `vilicus admin recover` again, with the same code: it is good until you typed the next one back |

The code keeps out who has the page or a copy of `core.db`. It does not keep out root, who can replace what is stored of it.
`vilicus status` shows a token that waits, and a recovery that is not finished. A token is over as you run `vilicus bootstrap finish`.

**One step is left in the browser: where you are alerted.** A recovery leaves your alerts where they went, which may be the phone you
lost: whoever has it sees when there is an alert, and not what about. Send a test there and type what it shows, or choose another
place, which your new passkey confirms. Nothing else waits for this step, except the first member of a household that has none.
If the push server is away for days, use the instance meanwhile, or choose a server that answers. The page shows the step first, and
`vilicus status` says so at each call, until a test arrived. The alert that says that the administrator came back still goes to the place before.

### The first member from the host

The administrator adds the first member in the browser. Take this way instead when they cannot, for example since the setup was
left at that step and their browser is gone, or when the first member is somebody else, with a device of their own. You need root at a
terminal of the host, the paper with the admin recovery code, and the person beside you.

```
sudo vilicus member enroll-first
```

1. Type the name and the language of the first member, then the code, which the prompt does not show. It is typed there and nowhere
   else: a page that asks for it is not this instance.
2. The command starts the Gateway again and shows the address of a page and a token, which works once, for 15 minutes. **The member
   types the token on their own device** and makes their passkey there. A browser that never opened this instance is best, as above.
3. The page goes on with the passphrase, the recovery secret and the notifications, which are theirs alone. They need pen and paper,
   and the phone the notifications go to. Press Enter at the terminal once the page says that they are a member. Before that, Enter
   says how far the token has come.
4. The command starts the Gateway once more and signs the member out. **In the same browser they made the passkey with, they close
   every tab of Vilicus, open the instance in a new one, reload it and sign in with the passkey they just made.** Type yes only when
   you see on their device that they are signed in, and no if they cannot. **Only what you see there counts.** Somebody whose
   passkey a false page stored can sign in as well, from anywhere, so that Vilicus knows of a sign-in proves nothing.

It is there while the instance has its administrator, no other step of the setup is open, and nobody is a member: the first member who
is stored ends it for good, but for the check of step 4. An adult of the household adds the others ("Another adult" below). An enrollment that was begun in a browser ends as the token is made, and leaves nothing.

| What happened | What to do |
|---|---|
| The code was wrong | Again, after the time the command names. The tries count together with those of `vilicus admin recover` |
| The token is over, or another browser brought it | The command again. It takes the token before back, and whatever was begun with it |
| The page stopped before the last step, or lost its answer | The command again. Nothing was stored. Delete the passkey that begins with "Member" on the device |
| The command ended before the last step, by itself or since you ended it, and there is a member now | Nobody checked who it is. Run the command again: it asks whether to check, and goes straight to step 4. `vilicus status` says until then that nobody checked. Nobody signs in as that member meanwhile, and the page they were enrolled in is signed out after 15 minutes |
| They cannot sign in at step 4 with the passkey they made | First make sure that it is the same browser, no private window, and the passkey that begins with "Member" ("Membre" in French). A private window that was closed has lost the key for good, and cannot be told from what follows. If they still cannot, somebody else may be the member: a false page used the token. Trust neither the browser it was typed in nor this Gateway. Stop `vilicus.target`, find out how it came there, and set up a new instance ("A new instance" above). This one has no data yet |
| An alert says that there is a first member from the host, and you did not run the command | Somebody is root on this host and has your code. Stop `vilicus.target`, find out who, and set up a new instance |

Step 4 does not find a false page that the browser keeps over a reload, which is why a browser that never opened this instance is best.

The administrator is told that the member was enrolled from the host, and so is the member. The token shows nobody anything of the
household, and neither does the code: they let a person begin, and that person chooses what opens their data.

### Another adult

An adult of the household adds another one, at a terminal of the host. You need root there, an adult who types their own passphrase, and
the person to add beside you, with their device, pen and paper, a dictionary, and the phone their notifications go to. Neither root
nor the administrator adds anybody alone.

```
sudo vilicus member add
```

1. Type the name and the language of the new adult. With more than one adult, say who adds them. **That adult types their own
   passphrase, which the prompt does not show, and lets nobody see it.** It is typed there and nowhere else: a page that asks for it
   is not this instance. It unlocks nothing.
2. The command starts the Gateway again and shows the address of a page and a token. **The new adult types the token on their own
   device**, in a browser where nobody signs in to this instance, best one that never opened it.
3. The page goes on with a passkey, the passphrase, the recovery secret and the notifications, which are theirs alone. It shows how
   much of the 15 minutes is left, which are for all of it. Press Enter at the terminal once the page says that they are a member.
4. As for the first member, the command starts the Gateway once more and signs the new member out, and they sign in again in the same
   browser, with every tab of Vilicus closed before. Type yes only when you see on their device that they are signed in, and no if they
   cannot. **Only what you see there counts.** Nobody signs in as them before this step.

Every adult gets a notification when somebody was added. It says that there is something, and not what: tell them yourself. Who was
added, and with whose passphrase, is in the log of the Core, which root reads with `journalctl -u vilicus-core`, by their ids.
The new member has their own data at once. They get what the household shares once three things are so: step 4 was done, 24 hours passed since they enrolled, and an adult of the household unlocked after
that. If their own data is unlocked at that moment, they lock it and unlock it again. When the notifications of an adult do not arrive
as the 24 hours are over, it goes on until they do, for 7 days at most. So it does while an adult is suspended, who cannot refuse
them: 7 days, unless that suspension ends before.

**Until then any adult can refuse them**, and the one who added them can take it back: on the page "Adults who were added", with a
passkey, or at a terminal of the host, with their own passphrase:

```
sudo vilicus member veto
```

Whoever is refused is signed out at once and cannot sign in any more, and **what they stored since they enrolled is lost for good**.
They can be added again from the beginning. If the adult who added them is suspended, they wait until another adult takes the addition over on that page, and the 24 hours begin again then.
`vilicus status` lists who waits, for what, and whose keys are still to be deleted.

| What happened | What to do |
|---|---|
| The passphrase was wrong | Again, after a moment that grows with each wrong one. The host has a delay of its own: wrong ones in a browser do not count here, nor these there. It is in the audit log |
| The time is over, the adult who adds locked their data or their time to be unlocked ended, or Vilicus stopped meanwhile | The command again. Nothing of the new one is stored, and what they wrote down opens nothing. Every adult gets a notification of this too. Delete the passkey that begins with "Member" on the device |
| The command says that an adult is being added already | One at a time. Type `end` to end that one, so that its token enrolls nobody |
| The page says that the token was used, and it was not you | Type `stop` at the terminal, which ends it, and find out who had it before you begin again |
| The command ended before step 4, and there is a new member | Run it again: it names them, goes straight to that step, and adds nobody else before. Nobody signs in as them meanwhile, and the page they were enrolled in is signed out after 15 minutes |
| They cannot sign in at step 4 | As for the first member: the same browser, no private window, the right passkey. If they still cannot, somebody else may be the member. Take the host off the network and find out what changed it. That member has none of the data of the household, and gets none. `sudo vilicus member veto` refuses them, and their name is free again. `sudo vilicus member suspend` (below) keeps them out at once and deletes nothing, until you know more |
| The command says that the new member is suspended | Another adult did it meanwhile. Nobody checks them while they are |
| A notification comes that nobody can explain, and the log of the Core says that an adult was added whom none of you added | Somebody is root on this host and has the passphrase of the adult it names. Lock, stop `vilicus.target`, and find out who |

### Suspending a member

If the account of a member may be in other hands, or an adult leaves the household, suspend them. It works at once:

```
sudo vilicus member suspend
```

1. The command lists the members. Type the number of the one to suspend.
2. Choose whose passphrase is typed: that of another adult, or that of the member for their own account. They type it themselves,
   and the prompt does not show it.
3. Read what it does, and type yes.

The member is signed out of every browser, none of their browsers and devices is paired any more, and their data is locked. They
cannot sign in, pair or unlock. Every adult is told, the member too. `vilicus status` lists them as suspended.

- **Nothing is deleted.** Their data, passkeys and keys stay. What they saw or copied before stays with them, and their passphrase
  still opens a copy of the files of this server that they can get at, such as a backup.
- **Their name stays taken,** so nobody else can be added under it.
- **The way back takes another adult**, who lifts the suspension in Vilicus with their passkey. It takes effect after a delay in
  which any adult can object, and the member then pairs their devices again. **This version cannot do that yet:** the member stays
  suspended until an update brings it.
- **The last adult can suspend themselves, and then nobody can lift it,** neither the administrator nor root. The command says so
  before it goes on.

| What happened | What to do |
|---|---|
| The passphrase was wrong | Again, after a moment. Each wrong one makes the next wait longer, up to five minutes |
| The command says that the Core is busy | Others unlock at this moment. Run the command again |
| The keys of the member are not what the Core wrote | The passphrase of another adult may do. If somebody has to be kept out now, stop `vilicus.target` |
| The audit log takes nothing | Nobody is suspended without a record. Bring `vilicus-audit` back first, or stop `vilicus.target` |
| An alert says that a member was suspended, and none of you did it | Somebody is root on this host and knows the passphrase of an adult; the audit log has which one. Stop `vilicus.target` and find out who |

### Stopping every assistant and plugin

If an assistant or a plugin does what it should not, anybody who is signed in stops all of them on the first page of Vilicus, with
"Stop all assistants". Where no page is at hand, or the page does not answer, root does the same:

```
sudo vilicus killswitch
```

It asks nothing and works at once. No assistant and no plugin may do anything from then on, their processes are stopped, and what
every member unlocked is locked. Members can sign in, unlock and pair a browser as before. Every adult is told.

- **An adult has them act again**, in Vilicus, with their passkey. Neither root nor the administrator can: whoever stops them by
  mistake asks an adult. What they were doing is not taken up again.
- **It holds over a restart**, unless the command says that it could not be stored: then it holds until Vilicus is started again.
  Settle what keeps the Core from its data directory, a full disk for instance, and run the command once more before any restart.
- **`sudo vilicus status` says that it holds**, since when, and how it is resumed, and ends with 5 until then. It also says when it is
  not stored. Who triggered it is in the alert that the adults get.
- **When no adult can sign in any more**, the assistants stay stopped until one has a passkey again.
- **What they already sent or changed stays as it is.** A change that was being made at that moment may still be made.
- When the command gets no answer, run it again, which does no harm. If no answer comes again, stop `vilicus.target`: that stops
  everything, the members included.

### Another admin recovery code

If the paper is lost, or somebody may have read it, sign in as the administrator, choose "Replace the admin recovery code", and
confirm it with your passkey. Every adult is told. Then run `sudo vilicus bootstrap finish` at once: **the code before works until the
next one is typed back,** and `vilicus status` says so until then.

### Alerts

Vilicus tells you of what matters when no page is open: that its certificate ends, or that the audit log lost entries. It does so
by a push server that understands what [ntfy](https://ntfy.sh) understands, and an application on your phone. The page of the setup
draws a topic that nobody guesses, has you subscribe to it in the application, and sends a test. The step is done once you typed
what the test shows. The notifications say that there is something, and not what.

- **A server of your own** is the better choice where there is one. It needs HTTPS with TLS 1.3, and a certificate that
  this host trusts ("The certificate of a push server" below). On the network of the household it has to be named first, by its name, port and range of
  addresses; the page leads there, and asks for your passkey.
- **`ntfy.sh`** needs nothing at home. It learns the public address of the household and when an alert goes out.

You change it later in the same way, after your passkey. The alerts go to the place before until a test arrived at the new one.

### The name

It is a whole name of the DNS, and no address: passkeys are bound to it, so it is hard to change once there are any. It has
to be Vilicus's own, since browsers go to it over HTTPS alone once there is an administrator, on every port ("HTTPS alone" below). It leads the
devices of the household to this host, and comes from one of three places:

- **A dynamic DNS service.** Many give a name below their own for nothing. Your ACME client proves that it is yours
  through the DNS (DNS-01), so no port of the host has to be open to the internet.
- **A private network** (an overlay such as Tailscale), which gives the host a name and its certificate. Every device of
  the household joins it. Android runs one VPN at a time, so its app and the tunnel of Vilicus exclude each other there.
  Most of these networks give addresses in 100.64.0.0/10, which are refused until you name their interface: `sudo vilicus
  instance listen --private-addresses tailscale0` ("Where Vilicus listens" below). The first steps of the setup are not on
  that network: if you reach this host through it alone, run `ssh -L 8444:127.0.0.1:8444 <this host>` on your computer and
  open `https://127.0.0.1:8444` there.
- **An authority of your own**, which you install on every device of the household, for a name that the DNS at home knows.

### The check

The browser that has the setup goes to the name and fetches a mark there, which it can only if the name leads to this
Gateway and it takes the certificate. Nothing else is served at the name before. No browser is held to
HTTPS at the name until the instance has its administrator, so a wrong name can be taken back.

- Use a browser in which you never went past a warning for that name: it would take a wrong certificate as well.
- Open `https://<the name>` on a second device too, before you confirm. An error of Vilicus is right there; a warning about the
  certificate is not.
- Behind a reverse proxy the check shows that the browser takes the certificate of the proxy. It says nothing of the way
  between the proxy and Vilicus.

While the setup is pending, a certificate that Vilicus cannot use does not keep the Gateway from starting: the page says what
is wrong with it. Once the instance has its name, or while the Core does not answer, the Gateway does not start with one.

### Beginning again

Until the first administrator exists, nothing is lost by it. If no browser opens the name any more, and a new certificate for
it is no way out, have the instance forget its name:

```
vilicus bootstrap restart
systemctl restart vilicus.target
```

The setup page is then at the address again, port 8444, with a new code from `vilicus status`.

### The code, and a setup that stops

- **The code** is good once, and for 15 minutes. The Core makes one each time it starts until the instance has its name,
  and writes that one to its journal, which the groups `adm` and `systemd-journal` can read, and whatever the journal is
  forwarded to. If that is more people than should set up the instance, use the next command instead.
- **Another code:** `vilicus bootstrap token`. It is shown on your terminal alone, and it ends the code before it and
  a setup that a browser has open. Run it when the code is too old, when it was used and its answer never came, or when
  `vilicus status` says that a browser has the setup open and it is not yours.
- **A setup that was left**, for a week or by a power cut, is no trouble: nobody can go on with it without a new code.
- **Once the instance is set up**, that is for good: a row of `core.db` and the file `/var/lib/vilicus/bootstrap-ended`
  each say it, and either is enough. An older `core.db` put back, or a new one made beside `wrappers.db`, does not open
  the setup again. A copy of the whole directory from before the setup ended does: put none back.
- **A setup that has its name** closes port 8444 for good: `/var/lib/vilicus/setup-ended` keeps its socket from being
  opened at any start. `vilicus status` has the address to go on at.
- **A setup page that says that too many tries came from your address** limits that address alone, and the code stays
  good. Wait half a minute. Behind a NAT, a port forward or a reverse proxy, you have one address with everybody who
  comes that way, and somebody else there can use up your tries: open the page on a device that is on the same network as the
  host, or on the host itself, at `https://127.0.0.1:8444`. Once the instance has its
  name that address is closed: close the proxy to the outside until there is an administrator, then wait half a minute.
- **Through a tunnel,** such as `ssh -L`, forward port 8444 to the same port 8444 of your device. From another port the
  page opens, and its check of the name always fails.

## One more browser

A browser that is not paired lets nobody in, not even with their passkey. A member pairs one more with their own passphrase, typed
at a terminal of the host. You need root there, the member, and the new browser, best with its screen in sight.

Log in as root at the console if you can, or with an account that does nothing else. In a desktop session every program of your account
can read what is typed after `sudo`, also where it is not shown.

**The passkey first.** A paired browser still asks for a passkey, so the member has to be able to use theirs in it:

| Where the passkey is | What to do |
|---|---|
| It follows an account or a password manager | Sign in to that on the new device first. If that is not possible there, use the phone that has the passkey, as below |
| On a phone, and the new browser is on a computer or on another phone | Have the phone there, with Bluetooth on for both. As the browser asks for the passkey, choose to use another phone and scan the code it shows. If the browser does not offer that, take another browser |
| On a security key | Have the key there: it is plugged in, or held to a phone |
| On another computer alone | It cannot be used here. Pair a browser on a device that has the passkey |

```
sudo vilicus device pair
```

1. Type the name of the member. It may also stand after the command, as with `vilicus unlock`; the history of the shell keeps it then, and
   other users of the host can see it while the command runs. The command starts the Gateway again, and whoever uses Vilicus waits a moment. It does so once each time
   it is run, also when no browser is paired in the end, and once more in step 7.
2. Open the page it names in the new browser, and reload it. A browser that never opened this instance is best: what a Gateway that was
   taken over once left in another could show a false page. Take no private window: it forgets its key as it is closed.
3. The member types their own passphrase at the terminal, which does not show it. That of another adult is refused. **The pairing
   asks for it there and nowhere else: a page `/pair` that asks for it is not this instance.** It unlocks nothing.
4. Type the code that is shown into the page, within two minutes. The page then shows a number.
5. **Read the number from the screen of the new browser** and type it at the terminal. It shows that the key Vilicus was sent is the one
   of that browser. If it is refused although you typed what the page shows, type `stop` and run the command again: the last four digits
   of the code may have been mistyped in the browser, which is the only one to know them. If a code that was typed right is refused so,
   somebody sent another key: do not use that browser.
6. Wait until the page goes on by itself, then press Enter. Nobody signs in there yet: Vilicus refuses it until step 7.
7. The command starts the Gateway again. The member closes every tab of Vilicus in the new browser, opens the address in a new one,
   reloads it and signs in with their passkey. **They type no passphrase into that browser before the command has ended well.** Look at
   their page, and type `yes` when it says that they are signed in. After two times `no` the command takes the browser away again.

The last step finds a false page that paired another browser and showed the same: Vilicus does not know the one in front of the member
then. It does not find one that keeps a copy of the key of this browser. Such a copy opens nothing without the passkey. A command that was
cut off before this step begins there when it is run again. Until then nobody signs in in the new browser, no other one is paired, and
`vilicus status` says that one waits.

The terminal says how many passkeys and paired devices the member has now, and so does an alert to every adult.

| What happened | What to do |
|---|---|
| The passphrase was wrong | Again, after a moment. The wait doubles with each wrong one up to five minutes, and nothing locks for good |
| The code is refused | It is over after two minutes, after a few wrong ones, and once it was used. Run the command again |
| The page was closed or loaded again before the number was typed | Type `stop` and run the command again: the key went with the page |
| The command says that it is not known whether the number had an effect | The page goes on by itself if it did. Run the command again: it begins with the check then |
| The member cannot sign in at the end | Type `no` twice: the browser is taken away. If the page said that Vilicus does not know this browser, take it that somebody is between it and Vilicus, and do not use it. If the member typed their passphrase into it, they change it |
| The member has more passkeys or devices than they know of | One is of somebody else, or of a browser that lost its key. The member signs in and opens "Your browsers and devices" from "Your account": it shows when each was paired and last used, and removes any of them. They remove what they do not know. If a passkey is not theirs either, they remove it in "Your account" too: it is good in any browser that is paired with them. `sudo vilicus member suspend` takes all browsers of the member away at once and keeps them out, and no command lifts that yet |
| The page says that the browser is paired with a member already | Two members who share a computer each take a browser profile of their own |
| The member has no passkey any more | `sudo vilicus member reenroll`, in the next section |
| More than one member has the name | The command does not guess, and pairs nothing |
| The command says that the member is suspended | Nobody pairs a browser with them until another adult lifts that |
| An alert says that a browser was paired, and it was not you | Somebody knows your passphrase and is root on this host. Stop `vilicus.target` and find out who |

A page that is false from the beginning can show a number that fits. That is why the Gateway is started again before the page is opened
and once more before the member signs in, and why the sign-in is looked at.

## A member who lost every passkey

This is for a member who can sign in nowhere any more and still knows the passphrase they unlock with: their phone is gone, or their
passkeys stopped working after the instance was renamed or restored. If one of their passkeys still works, they need a browser and not
this: `vilicus device pair` above. Without the passphrase only their recovery secret helps. The administrator comes back with
`sudo vilicus admin recover`.

You need root, the member, the browser they want to use from now on, and the phone that their notifications go to, or another one. As for
one more browser, log in as root at the console if you can.

```
sudo vilicus member reenroll
```

1. Type the name of the member. It may also stand after the command; the history of the shell keeps it then.
2. The command starts the Gateway again. Then the member types their own passphrase. Yours does not work for somebody else.
3. The member opens the page that the command names, in the browser they want to use, best in one that never opened this instance, and
   reloads it. They type the token that the terminal shows. It works once, and for 15 minutes.
4. **The page asks for the token first and for the passphrase second.** A page that asks for the passphrase first is not this instance.
   From the token on there are 15 minutes for all the steps.
5. The member makes a passkey, has a test sent to where they are alerted, and types what it shows. They may choose another place there.
6. The page shows the passkeys and browsers that the member had. **All of it stops working that they do not tick**, and nothing is ticked
   beforehand. They are signed out everywhere, and their data is locked. Every adult gets an alert with the numbers.
7. Once the page says that it is done, press Enter. The rest is as for one more browser: the command starts the Gateway again, the member
   signs in from a new tab with the new passkey, and types no passphrase before the command has ended well. Type `yes` when you see that
   they are signed in. After two times `no` the command takes the browser away.

Until step 6 is done nothing of the member changes, and whoever stops before it leaves them as they were. The next run of the command ends the
one before, for whichever member that was.

| What happened | What to do |
|---|---|
| The passphrase was wrong in the page | Again, after a moment. After a few wrong ones the token is over: run the command again |
| The page was closed or loaded again | It goes on where it was. If it asks for the token, type the same one again. If it has to make the passkey again, delete the one before from the device |
| No test arrives | Choose another place on that page. Without a place that reaches the member it does not end |
| The page says that the chosen device has a passkey already | Vilicus still knows one that is on it. If it works, pair a browser instead. If not, make the new one on another device |
| The page says that another member signs in with this browser | Take another browser, and run the command again |
| The member cannot sign in at the end | Type `no` twice. The browser is taken away, and the passkey that was made is still one of theirs. Run the command again and keep nothing that is not theirs: that revokes it |
| The command says that the member is suspended | They come back once another adult lifts that |
| The command says that a browser still waits for its check | Finish that first: it begins with it |
| An alert says that somebody came back, and it was not you | Somebody knows your passphrase and is root on this host, or stood beside somebody who is. Have another adult suspend you, and find out who |

## The two keys

`/etc/credstore.encrypted/vilicus.instance-key` opens `core.db`, and `vilicus.audit-key` beside it the audit log.
Each is sealed by `systemd-creds`, and systemd gives each to its own unit alone.

- **With a TPM** they open on this host only, while Secure Boot is in the state it was in when they were made
  (PCR 7). An upgrade of the kernel does not matter. The disk alone opens neither. The whole machine does: any
  system that starts on it in the same state of Secure Boot can open them, a live image signed under the same
  authorities included, and with Secure Boot off most likely any system.
- **Without one** they open with `/var/lib/systemd/credential.secret`, on the same disk: file permissions alone
  protect them, and whoever takes the disk has both. The command says so, and asks. Many machines have a TPM that
  is switched off in the firmware, and to the system that looks as if there were none: switch it on first. No later
  command seals the keys to a TPM.

### The machine id

This is for a host without a TPM. `/var/lib/systemd/credential.secret` belongs to the machine id under which systemd made
it, that of `/etc/machine-id`. When systemd reads it under another one, it takes it for a file that was left over from
another machine, and **deletes it**, also when the first machine id is back later. Two things stand against that:

- **No start of Vilicus has it deleted.** `vilicus-host-secret.service` runs before the Core, the audit writer and the
  Gateway, and compares the file with the machine id without having systemd read it. When they do not fit, none of the three
  starts, nothing is lost, and `journalctl -u vilicus-host-secret` says why. Whatever else that check finds wrong, a full
  disk for one, is said there and holds no start back. If the check itself is cut off or cannot run, the three do not start
  either: `systemctl status vilicus-host-secret` shows it.
- **There is a second copy**, `/var/lib/vilicus-host/credential.secret`, for root alone. `vilicus instance create` makes it, or
  the first start of an instance from before, once both keys opened. A secret that does not open them never takes its place.
  As the check finds a file that does not fit, it keeps that one too, as `credential.secret.before-1` beside the copy.

Neither helps against another service of the host that has a sealed credential: systemd deletes the file as it starts. The copy
is for that. `sudo vilicus status` says what is wrong, and works without the Core. Then there are two ways:

- **The machine id changed by mistake, or `/etc/machine-id` is empty or gone.** Put the one of before back, and start the host again.
  If you do not know it any more, the directory of the journal in `/var/log/journal` has it as its name. If Vilicus then
  says that the secret is gone, go on with the next way.
- **The host keeps its new machine id, or the secret is gone.** As root, at a terminal:

  ```
  systemctl stop vilicus.target
  vilicus host-secret restore
  systemctl start vilicus.target
  ```

  It opens each key with whichever secret this host still has for it, the copy or the file of systemd, and seals it again
  under the secret the host has now. The household and the audit log stay as they are. It can be run again if it was cut off.
  Before it asks, it says what will not open any more: what other services sealed under a secret that systemd deleted, or
  deletes now, and the key of a certificate that you sealed yourself (`vilicus.tls-key`), which you seal again.

**The secrets of before are kept**, as `/var/lib/vilicus-host/credential.secret.before-1` and so on, for root alone. None is
overwritten, and a purge erases them with the copy. With one of them you can still open what another service sealed. Never
name the file itself to systemd, which would delete it, but a copy with the head of the secret of now, as root:

```
umask 077
{ head -c 16 /var/lib/systemd/credential.secret; tail -c +17 /var/lib/vilicus-host/credential.secret.before-1; } >/run/secret-of-before
chmod 0400 /run/secret-of-before
SYSTEMD_CREDENTIAL_SECRET=/run/secret-of-before systemd-creds decrypt --name=<name> <sealed file> -
shred -u /run/secret-of-before
```

The name is mostly that of the sealed file. It writes the credential in clear to the terminal. If the secret of now is gone,
`systemd-creds setup` makes one. Delete a secret of before once Vilicus starts, `sudo vilicus status` says nothing of the secret of
the host, and every other credential you need opens: with it and a copy of the disk of then, the keys open.

**A clone of a virtual machine is a second host with the keys of the household.** With a machine id of its own it does not start
Vilicus by itself. After `vilicus host-secret restore` it does, and the household runs twice: both send to one push destination
and to one remote audit sink, and the passkeys work at both. Nothing notices a clone that keeps its machine id.

The copy is on the disk of this host, and is lost with it, or with a new installation that does not bring
`/var/lib/vilicus-host` back. So as soon as the instance is made, copy these two together to a place away from the host, and
again after each `vilicus host-secret restore`. Keep them as you would keep the keys, since with a copy of the disk they open them:

```
/etc/machine-id
/var/lib/systemd/credential.secret
```

- **A system that was installed again** has another machine id. Put both files back together with the data and
  `/etc/credstore.encrypted`, before Vilicus is started for the first time. With `/var/lib/vilicus-host` in place of the two,
  `vilicus host-secret restore` does it as well.
- **If both the secret and the copy are gone**, stop Vilicus, put both files back from away, the secret with the owner root and the
  mode 0400, and start it again. Without them the keys are lost ("When a key does not open" below).

What the file of systemd looks like is no promise of systemd's. All this was tried with systemd 257, the one of Debian 13. On any
other version a file that does not fit holds no start back, since nobody knows what it means there. It is kept as
`credential.secret.before-1` first, for `vilicus host-secret restore`. The journal and `vilicus status` name such a version also
while all is well.

**With a TPM, hold back updates of the lists of Secure Boot** (`db`, the authorities, and `dbx`, the revocations),
which `fwupd` or a new firmware can bring. PCR 7 measures these lists, so after such an update the keys no longer
open, and it often cannot be undone: `dbx` is made to grow only. A later version seals the keys again before one.
Until then, and without a backup, such an update can cost `core.db` for good. `fwupdmgr get-updates` lists what would
come; update the firmware and these lists by hand, never automatically.

## Swap

Vilicus does not start by itself on a host where its memory can reach swap that is not encrypted: `vilicus-swap.service`
runs before the Core, and `journalctl -u vilicus-swap` and `vilicus status` say what it found. An installation of Debian
with a swap partition is such a host, and the installation of Vilicus says so. There are two ways for it, as measured on
Debian 13:

- **When the host hibernates**, all of its memory is written to the swap, the keys and what the members have open
  included, and it stays there after the host is back. Nothing that Vilicus does keeps its memory out of that.
  `nohibernate` among the parameters of the kernel rules it out. A host with swap can hibernate without it, whether it
  ever does or not, unless the kernel is locked down, as Debian has it with Secure Boot.
- **While the host runs**, the kernel keeps the memory of the processes of Vilicus out of swap (`MemorySwapMax=0`). A
  kernel does not if its memory controller is off, by `cgroup_disable=memory` for one, and then what the members have
  open can be written there at any time. systemd shows the line all the same, so the check asks the kernel.

Where neither is so, Vilicus starts, and `vilicus status` names the swap. One thing is left there: a command of root at
a terminal is none of these processes, and what it has in memory can be written to the swap, but for the secrets you
type.

Otherwise you can do one of these:

- **Encrypt the swap.** A swap in an encrypted volume is encrypted. So is one with a new key at each start, by a line in
  `/etc/crypttab` with `/dev/urandom` and the option `swap`; the host cannot come back from hibernation with that.
- **Turn it off for good:** `sudo swapoff -a`, and take its line out of `/etc/fstab`. Then `sudo systemctl start
  vilicus.target`.
- **Rule out hibernation**, if that is all it says: add `nohibernate` to `GRUB_CMDLINE_LINUX` in `/etc/default/grub`,
  run `sudo update-grub`, and restart the host.
- **Take the risk:** `sudo vilicus host acknowledge-swap` shows what it is for this host, asks, starts Vilicus and has
  it in the audit log, with the number of areas and without their names. It holds for the areas and the risks you were
  shown, and is asked for again when there is more: another area, or a kernel that can hibernate and could not before.
  An area is known again by what stays over a restart: the identity of its volume, its disk and partition number, or the
  path of the file and the disk that is on. Where a disk tells no such name, as that of some virtual machines, the
  acknowledgement is for every swap device without one, or for that path on any disk; the command and `vilicus status`
  say so. The setup page says that it was accepted, before the passkey of the administrator is made. `vilicus status`
  shows it as long as it stands, also when the swap is encrypted later. To take it back: `sudo rm
  /var/lib/vilicus-host/swap-acknowledged`; the next start is without it.

To encrypt the swap or to turn it off does nothing about what was written there before. Overwrite the old area, or treat
the disk as one that has the keys.

Each active area counts, a file as well as a partition. It is encrypted if every device it is on is, below a volume, a
RAID or a loop device too. Compressed memory (zram) is no disk, unless it has a device behind it (`backing_dev`), which
then counts. What the check cannot make out counts as not encrypted, and it says why. A disk that encrypts by itself
does not say so, and counts as not encrypted, and so does a volume on encrypted ZFS. What is not noticed: a device
mapper that encrypts with no key (`cipher_null`), and a volume that is still being encrypted in place. The check looks
from its sandbox, which cannot enter a directory that is closed to other users, nor `/tmp` and `/var/tmp`: keep a swap
file elsewhere, such as in `/`. The look is a unit of its own, `vilicus-swap-look.service`. The command and `vilicus
status` have it run and tell what it saw, and it neither fails nor fills the journal for what it finds. The check runs
at each start of the Core. **What becomes possible after that is not seen while the Core runs:** swap that you add, or
hibernation. A service that turns swap on by itself, and not by a swap unit or `/etc/fstab`, may do so after the check:
that start passes, and the next is held back. And while a program holds memory that no image may have (`memfd_secret`),
the kernel says that it cannot hibernate: it can once that program ends. `vilicus status` looks again each time, and
tells you before the next start is held back, which may be one after a crash.

## When a key does not open

The Core, or the audit writer, then does not start, since systemd gives it no key, and systemd tries again after 1
to 30 seconds. `journalctl -u vilicus-core -u vilicus-audit` has the reason, and `vilicus instance create` tells it
too. Delete nothing, and move nothing away, before you know it.

- *Secure Boot was turned on or off:* turn it back. The keys open again.
- *The keys or the lists of Secure Boot changed, or the firmware was reset or updated:* put the former state back if
  the firmware can. An update of `db` or `dbx` may be impossible to undo: the keys are then lost here.
- *The TPM is off:* enable it in the firmware.
- *The disk is in another host, or the TPM or the mainboard was replaced:* the keys are lost here. Take them from a
  backup.
- *`/var/lib/systemd/credential.secret` is lost or another one, on a host without a TPM:* `sudo vilicus status` says which, and
  whether the copy on this host opens the keys. If it does, `vilicus host-secret restore` seals them again ("The machine id"
  above). If not, put your copy from away back, with the machine id it belongs to. Without any, the same as in another host.

This version makes no backup of its own, and a copy of a key that is sealed to a TPM opens on no other host.

- **The instance key is lost**, without a backup: nobody can open `core.db`. What the members wrote does not depend
  on this key, and still opens with their own secrets, but **this version has no command that brings the household
  back** without its instance key. Keep every file: a later version is to have one.
- **The audit key alone is lost**: the audit log opens no more. The Core still starts, and nothing makes a new audit
  key for an instance that is there. On a host that is to have a new instance, move the old audit key away, and
  keep it: the command makes nothing beside one that does not open. It makes no new audit key beside an audit log
  either: move that log away too, and keep it.

## The audit log

`/var/lib/vilicus/audit/audit.db` holds one entry for each action, chained by hashes under the audit key. The audit
writer alone opens it, and only ever adds to it. `journalctl -u vilicus-audit` says when it records nothing, and why.
It needs no restart of the Core once it records again.

Before each command and each action that cannot be undone or that only a person may do, the Core asks the writer whether
its log takes entries. It refuses them while the writer is stopped, or has no key, no log or a damaged one, and says so.
The entries of the rest wait, encrypted, in `/var/lib/vilicus/audit-spool`, and are recorded in their order once the
writer is back. That file has room for `audit_spool_size` of them. Reads and refused requests take four fifths of it at
most, and reads are refused beyond, but for `vilicus audit verify`; once it is full, everything else is refused too, but
a member can still unlock and lock. Without that file, or with one that was changed, the entries that waited there are
lost: the Core tells the instance admin, and goes on. An older `core.db` put back beside it loses none of them, so leave
the file there; put back together, an older `core.db` and an older file lose what came since, and nothing tells. A disk
that is full or too slow, or a writer that ends at each entry, shows only as an entry is sent: what began before the
Core found out stands, and its entry waits as well.

- **An entry that the writer neither takes nor refuses**, such as one it ends at each time, keeps all others waiting:
  the journal of the Core says that the writer does not answer, and never that it records again, while that of the
  writer shows it start each time. Look for a full disk or a damaged log first, which do the same: what waits is
  recorded once that is over. If nothing else helps, stop `vilicus.target`, move `/var/lib/vilicus/audit-spool`
  away, keep it, and start again: the Core makes a new one, and **every entry that waited is missing in the log**.
- **To put a log back**, stop the writer first: it holds the files it opened, and one that is written over
  under it is at best refused. `audit.db-wal` holds the last entries until the writer stops well: keep it with the
  `audit.db` it was beside, and never put one beside another `audit.db`. As root, with the log in `/path/to/log` and
  an empty directory `/path/to/aside`:

```
systemctl stop vilicus.target
find /var/lib/vilicus/audit -name 'audit.db*' -exec mv -t /path/to/aside {} +
install -m 0600 -o vilicus-audit -g vilicus-audit /path/to/log/audit.db* /var/lib/vilicus/audit/
systemctl start vilicus.target
```

- **The log is missing.** The writer begins no other, since the last one may only be misplaced, and records nothing.
  An `audit.db-wal` or `audit.db-shm` without its `audit.db` is a log that was lost too: the journal names it, and
  `vilicus instance create` begins no log beside it. Put the log back. To give it up for a new log, which is a step
  of root and shows as a log of another id, move what is left away as above, then:

```
install -m 0600 -o vilicus-audit -g vilicus-audit /dev/null /var/lib/vilicus/audit/new-log
```

  The writer removes that file as it begins the log, and also when it finds an `audit.db`. `vilicus instance create`
  leaves it for a new instance. The Core tells the instance admin that another log took the place of the last one, which
  is what to expect here, and tells it again each day until `vilicus audit acknowledge`, as below.
- **The log does not open, or is not as the writer left it.** The writer leaves the files as they are and records
  nothing until it is started again. Copy the directory away before you change anything. While it runs, the writer
  takes any change by another process for damage, also of a mode, an owner or a hard link, and SQLite run by root
  changes one as it opens the log: copy the files and look at the copy. In one case the writer writes: when
  `audit.db-wal` alone was removed or replaced, its entries go into `audit.db`, and a restart goes on from them.
  Before that restart, move away an `audit.db-wal` that was put in its place: with an older one there, the log would
  go back to it.
- **To check the log**, `vilicus audit verify` as root has the audit writer read it from its first entry to its
  last, while entries go on being recorded. It shows the entry count and the head hash, or the earliest entry that does
  not hold. A large log takes a while: the command says how far it is. Its result is in the journal of the audit writer
  too, the Core keeps the last one, and the check has its own entry. A check that finds a break changes nothing: a
  writer that can still add entries goes on, after the break. A log that is gone is a break when the writer that runs
  had it open, or for `vilicus audit compare`; otherwise the command says that there is no log to check. A command
  that is interrupted before its end leaves no entry and no result: at most the journal of the audit writer has it.
  The check reads the entries, and not the index of their ids: when that is damaged the chain is whole all the same, and
  the writer says so in its journal once it can add no entry.
- **The disk is full.** An entry is refused until there is space again; nothing needs a restart.
- **What the chain does not show.** Whoever can read the audit key, root on this host first, can write another log.
  Nor does the file show that its end was cut, or that an older copy was put back, while the writer was stopped. Only a
  hash kept elsewhere shows it. The Core keeps one in `core.db`, and tells the instance admin when the log has it no
  more. That misses the entries of about the last minute before a crash of the Core, and `core.db` and the log put back
  together. Unless a remote audit sink is set (below), nothing leaves this host by itself: note the entry count and the head hash that
  `vilicus audit verify` shows, off this host, and `vilicus audit compare` asks for them and checks that the log still
  has that entry. One that does not match may be mistyped: the command says that first, and what `vilicus audit verify`
  found last stays. A running writer sees a change of its files at the next
  entry or status, unless it falls within the moment an entry is written, or leaves the size and the change time as
  they were: root can do that through the clock or the disk.
- **"It has not the last of them any more as it was"**: the end of the log was cut, an older copy put back, or the file
  is damaged. Entries go on being recorded, after the end it has now. Copy the directory away as it is, and run
  `vilicus audit verify`: it finds the entry of a damaged file that does not hold, and finds a log that was cut whole.
  If nobody meant it, look in the backups for the last log that has the entries. To put that one back shows the same
  alert again, for the entries that were added to the short one. The alert comes back each day, also after you received
  it and after a restart, until `vilicus audit acknowledge` at a terminal: it shows how many entries there were and were
  left, and when the Core saw it. Another lost end before that waits with the first one, and is told within the hour,
  with the numbers of the largest; the journal of the Core has each. The largest is an older copy that grew since, of
  which nobody knows how many entries are gone. A log that another one replaced has an alert of its own, and does not
  hide a lost end: the command shows both. One after the acknowledgement is a new alert.
- **"The audit writer does not say whether the audit log still has its last entries"**: for five minutes, no comparison of
  the log with the place the Core keeps came to an end. Entries may be recorded all the same, and a log that was cut
  meanwhile is not noticed. The journal of the Core has why the first attempt failed, and says when the log is
  compared again.

## The remote audit sink

Whoever is root on this host can write another audit log that is whole. A server elsewhere, the **remote audit sink**,
keeps the end that the log had every quarter of an hour: a log that is cut or written again afterwards no longer has
those. The instance admin sets its URL in Vilicus, on the page `/audit-sink` that the home page leads to, with a passkey, and every adult is told. There is none until then.

**What it needs.** An HTTPS server with TLS 1.3, under a name whose certificate this host trusts. A sink on the network
of the household is first named as a private destination on the page `/private-destinations`, as for a push server. It takes a `POST` to the path of the
URL, with a body of 512 bytes at most, and answers with a status of 200 to 299 once it has kept the record, and never
before. For each record it adds one line to a file: the time by its own clock (RFC 3339), a space, and the body in
hexadecimal.

**It must only ever add.** Vilicus asks for no right to read, change or delete there: give it none. If the sink runs on
this host, or if a key or a password on this host lets somebody delete there, it proves nothing.
`/usr/share/doc/vilicus/examples/audit-sink.py` is such a receiver, for Python 3.11 or later. Copy it to the other
host, choose a long random path, write it to a file that only the user of the receiver can read, and put a web server with
a certificate in front of it, which passes that path on and no other. The access log of that web server has the path of each
request: turn it off for this one. Whoever knows the path can add lines, not change any: they are told apart from the records of this instance,
and they fill the file. When the disk of the sink is full, it takes nothing more, says so, and Vilicus tells every
adult after a day.

**What its operator learns.** The address that your connection comes from, or that of this host if the sink is at home;
when Vilicus runs, stops, and has no network; and when a backup is made, with its number and hash. Not when something
happened in the household: a record goes at the same interval and with the same length whether or not anything was
recorded, and what it says of the log is encrypted.

**Without the instance key the copy is worth nothing**: it cannot be opened. This version makes no backup, so whoever loses
this host, or its TPM, cannot use the copy any more.

**To compare**, bring a copy of the sink's file to the host as `/path/to/records.txt`, and as root:

```
vilicus audit compare-sink
```

It asks for the path, checks the whole log as `vilicus audit verify` does, and says whether the log still has each
place that the sink was sent. If one is missing, it gives the last record that holds and the first that does not, with
the times of the sink: what was changed was changed after the second of the two was taken. If the sink began a new file, join
its files in their order first: otherwise the first record of the new one names one that is not there.

A log that has every place may still not be well. The command ends with status 5 when the file is not what a host and a sink
that always run leave behind: more than half an hour without a record, the same entry named for more than a day, records that
go back, that name no place any more, that are there twice or are missing, or a file that ends long before the log does. It
says how many of each there are, and shows each up to a bound, the longest times first of all. **A hole counts like the end
of the file**: what was changed in the log of that time is not found. A host that was off, an outage of the network, a holiday
or the time since the file was copied are good explanations. Look for one for **each** of the times, not for the longest alone.

A shorter hole or stay is not one of those, but the command always shows the longest of each, and how many entries the log
has after the last one that the file names.

**A difference stays** once it was found: `vilicus audit verify` cannot see it, and does not end it. What ends it is a
comparison with a file that has that entry again and in which nothing needs an explanation, or `vilicus audit acknowledge`
at a terminal, once you know the reason.

- **After a break-in, do not trust the answer of that host**: whoever is root there can have the command say anything.
  Compare on a system that was not broken into. Which one can open the keys depends on how they were sealed ("The two keys"
  above):
  - *With a TPM*, this very machine and no other, started from a clean medium in the state of Secure Boot in which the keys
    were made, such as a live image of the same distribution. This way was not tried with this version yet.
  - *Without one*, any clean host of the same distribution, with the steps below.
  - *If neither is possible*, there is no comparison that proves the log whole: another host in the place of one with a TPM
    needs a backup, which this version does not make. Keep the copies and the file of the sink.
- **Without a TPM, on a clean host.** It is for this alone: it takes the machine id of the suspect host, so the two are never on
  one network, and it is erased afterwards. The steps were tried once with this version, between two virtual machines of Debian 13, from
  the copy to a comparison that found every place. Best is to take the copy from the disk while another system runs. On the suspect host itself:

  ```
  systemctl stop vilicus.target
  tar -C / -cpf /path/to/away.tar var/lib/vilicus etc/credstore.encrypted etc/machine-id var/lib/systemd/credential.secret
  ```

  Whoever has that file can open the household as root of that host can: keep it as you would keep the keys. On the clean host, as
  root, with the package, that file and the copy of the file of the sink:

  ```
  DEBIAN_FRONTEND=noninteractive apt install ./vilicus_<version>.deb
  systemctl stop vilicus.target
  ```

  Take it off the network now, before Vilicus runs with the copies: it would send records of its own to the sink. Then:

  ```
  mv /var/lib/vilicus /var/lib/vilicus.empty
  tar -C / --same-owner -xpf /path/to/away.tar
  systemctl start vilicus.target
  vilicus audit compare-sink
  ```

  The package has to be there first: its users have other numbers on each host, and `tar` gives the files to the users of those
  **names**, which it can only if there are any. Unpack the whole file before the first start, with the machine id in it: without it
  Vilicus does not start, and another service of that host can have the secret deleted that opens the keys ("The machine id" above).
  Unpack the file again if that happened. That
  the file ends some time before the log is to be expected here: the time since the copy of it was made is the explanation.
- **A comparison on the suspect host itself** can only accuse. A difference, or a hole that nobody can explain, is a reason to
  act on, since nobody who hides a change shows one. That it finds nothing proves nothing.
- **What a result does not say.** Nothing of the entries after the last record, nor of those in a hole: up to a quarter of
  an hour, or as long as the sink was away. Nothing of what was written falsely while it happened: somebody who is root can have false
  entries recorded, and false records sent, from then on. They hold the key of the records, so they can also make some
  that look old. They cannot change what the sink has, nor the times and the order in which it took them, and the
  command goes by those alone, not by the time that a record says of itself.
- **Records missing from the file** are counted: each record names the last one that the sink said it took. A sink that
  lost some, or says that it took what it did not, shows this way, as soon as a later record is there. Only the record that Vilicus sends at its stop is named by none.
- **When the sink takes nothing**, Vilicus goes on and tries again, for as long as it lasts. Nothing waits for it, and
  nothing is kept for it: the next record says where the log is by then, which covers all that is before. Every adult
  is told once it lasted a day.

## Removing

- `apt remove vilicus` stops Vilicus and removes the programs. The data, the keys and the settings stay, and
  an installation takes them up again.
- `apt purge vilicus` **erases the household**, once you confirmed it twice at a terminal: the data of every member,
  the audit log, both keys with the copy of the secret of the host, `/etc/vilicus` and the users `vilicus-*` with their groups. It shows what the host has
  first. The first answer is `yes`, the second `erase everything`, typed in full. Without a backup nothing brings the
  household back, and this version makes none.
- Any other answer, Enter, the end of the input or an interrupt keeps the household, and the purge still ends. Under
  apt an interrupt does not reach the question: press Enter. What is typed before a question shows does not answer it.
- dpkg removes `/etc/vilicus/vilicus.toml` before the package can ask. If you had changed it, a copy is left as
  `/etc/vilicus/vilicus.toml.kept`, a mere removal leaving one too. Nothing reads or restores that copy: after another
  installation, copy it over the default file yourself. Do that before you change the new file: the next removal
  puts what you changed there in the place of the older copy. A confirmed purge erases it.
- **Without a terminal nothing is erased**, since nobody can confirm it: with `DEBIAN_FRONTEND=noninteractive`, or when
  the input or the output of dpkg, of apt or of aptitude is a pipe or a file. `apt purge -y` at a terminal still asks.
  No answer can be given beforehand, by debconf or otherwise.

After a purge that kept the household, an installation takes it up again, as long as its keys are there. To erase it
later, install the package again and purge it at a terminal. There is no command for it here on purpose: `rm`, with
`--one-file-system` too, goes through a bind mount and empties the directory of the host that is mounted there.

A purge refuses, and erases nothing, when `/var/lib/vilicus` is a link, when something is mounted inside a directory
it would erase, or on a key, or cannot be ruled out, as in a chroot without `/proc`, while the lock of the data is
held, by the Core, by `vilicus instance create` or by `vilicus host-secret restore`, or while a process of one of the four users runs. It does not look
for another process that has a file of the data open, such as a backup run by root. It says what it found; set that
right and run it again. It looks before the questions and once more after them. Then it erases in a view of the mounts
of its own: something mounted in that last moment is unmounted by it, and not erased. The data may have a file system
of their own, mounted on `/var/lib/vilicus` and owned by `vilicus-core`. It follows no link out of the directories. A
file it cannot remove makes it fail: run it again as well.

Where the system gives it no such view, as in a chroot or in a container without `CAP_SYS_ADMIN`, a purge at a terminal
fails each time. Purge on the host itself, or end the purge and keep the household there with
`DEBIAN_FRONTEND=noninteractive apt purge vilicus`.

What stays, and is named at the end:

- what a key leads to, if you put a link in its place. The link goes, so a purge that fails names it too and the next
  one no longer can;
- what lies under a file system mounted on `/var/lib/vilicus`: look there yourself;
- every other `vilicus.*`, `vilicus-ai.*` and `vilicus-plugin.*` in the credential stores of systemd: a copy you made,
  or a credential you gave a unit, the certificate of the instance and its key (`vilicus.tls-*`) among them;
- a user of Vilicus whose home or shell you changed, and a group that is the primary group of another user. A user
  `vilicus-*` you had made yourself before the first installation, with `/` as its home and `nologin` as its shell,
  cannot be told from one of the package, and is erased.

What an erasure is, and is not:

- **It overwrites nothing.** The blocks of the files can stay on an SSD, in a snapshot, on a file system that copies on
  write, and in any copy of the disk, the two sealed keys and the copy of the secret of the host included.
- Without the instance key, `core.db` does not open, and without the audit key the audit log does not. The files of a
  member do not depend on either: they stay as strong as the passphrase and the recovery secret of that member.
- Whoever finds a sealed key again can open it on this machine with its TPM, in the same state of Secure Boot, or
  without a TPM with `/var/lib/systemd/credential.secret`, which is of systemd and stays.
- So if the disk leaves your hands and was not encrypted as a whole, erase all of it by the means of its maker.

It leaves what is not of the package: chrony, the messages of Vilicus in the journal, your own drop-ins for its units,
and copies you made, also of a key in a credential store, which it names. A user `vilicus-*` whose home or shell you
changed stays too. Files you keep elsewhere under the number of one of these users can come to belong to a later user:
give them another owner first.

## The profile

`ci/unit_profiles.toml` declares every line of every unit file, and `ci/check_units.py` fails on any
difference. The check also holds the lines it asks of each unit, so a unit weakened together with its
declaration fails too: a change to a unit is a change to all three. The review of a change judges what the check
does not: `Description=`, and how large a time, a limit or another number marked `*` there is. No drop-in and no
polkit rule is shipped.

## Units without a process

Neither `vilicus-ai@` nor `vilicus-plugin@` has anything to run in this version. Each says it in its `Description=`.

## Stopping and starting

Act on `vilicus.target`: `systemctl restart vilicus.target`, `systemctl stop vilicus.target`. systemd then does
it in one job, in which the Core ends before the audit writer that records its last actions. A stop returns once every
member ended; a start returns before they are ready, so ask `systemctl status 'vilicus-*'`. The host's own stop
keeps that order too. `systemctl stop` with several names makes a job of each. An audit writer that
is told to stop while the Core has its connection takes nobody new, and serves the Core until it leaves, for 40 seconds
at most: `systemctl stop vilicus-audit` alone can take as long.

The target holds the Core, the Gateway, its sockets and the directory of its socket of the Core, the audit writer,
the egress proxy, the sockets of the units helper and the mount for the directories of the instances. The AI
processes and the plugins are not in it: the Core has them started, and they stop with
the Core. `vilicus-clock-wait.service` runs once for each boot and has nothing to stop. A member that fails, or is
restarted by name, leaves the others running: the audit writer can restart without locking every member.

A service of the target that fails is started again for as long as it fails, after a delay that grows
exponentially from 1 to 30 seconds: 1, 2, 4, 8, 15, then 30. Each failure is in the journal; `systemctl status`
shows `activating (auto-restart)`, not `failed`.

- The delay does not shrink after a healthy time. After a series of failures, `systemctl restart vilicus.target`
  brings it back to 1 second.
- A socket is not started again by itself: one that fails stays down until the target is started again, or for
  the units helper's socket the Core.
- An attacker who can make a service fail may try again without end, every 30 seconds.
- Each such restart of the Core also starts an audit writer that was stopped by name.

## AI processes and plugins

The Core has systemd start each as an instance: `vilicus-ai@<role>-<member>-<provider>`, where the member is eight
characters of its identifier, `vilicus-ai@researcher-<task>`, or `vilicus-plugin@<name>`. An instance has 64 MiB and 16 tasks, and all of them together what
`vilicus-instances.slice` gives: `systemctl status vilicus-instances.slice` shows them. When the slice is full, one
more does not start, or the kernel ends one that wants more memory.

`vilicus-peer-directory@<name>` makes the directory where an instance finds the Core's socket, before the instance, and
removes it afterwards; a restart of the instance makes it anew. It runs nothing: do not start it by hand. All these
directories are on `/run/vilicus/peer`, a small file system in memory that `run-vilicus-peer.mount` mounts before the
Core starts. A Core that runs does not see a new one: after a stop of that unit by name, restart `vilicus.target`.
The directory of the Gateway is there too, made by `vilicus-gateway-directory.service` before the Core starts. It stays
when the Gateway or the Core alone is restarted. If that unit fails or is masked, nobody can use the instance over the
network: the Gateway answers 503, `gateway.core_unavailable`, or nothing while the instance has no certificate, and the
journal of the Core says "the Gateway has no socket" and why. The host's CLI works. Settle what the journal of
`vilicus-gateway-directory` shows, then restart `vilicus.target`, which locks every member.

Start and stop no instance by hand. A restart of the Core restarts the instances with it, and the Core stops, within half
a minute, each one that it did not start itself, one that you restarted included.

A plugin is an executable that root installs as `/usr/lib/vilicus/plugins/<name>`. What an instance must keep secret comes
from the Core, over that socket: no file and no credential of systemd holds it.

## The host's CLI

`vilicus status`, `vilicus unlock <member>` and `vilicus <noun> <verb>`, as root, ask the Core that runs, and the commands on the audit log the audit writer
first; `vilicus instance create` and `vilicus host-secret restore` alone work without the Core, and want it stopped, and `vilicus host acknowledge-swap` starts it. A command needs a terminal when it
has a question, and takes no secret from an argument, a variable, a file or a pipe. What is typed behind a command is no secret:
where the Gateway listens, for `vilicus instance listen`, the name of a member, for `vilicus unlock`, and the id that `vilicus events replay` works on. Before it sends anything it checks
that the unit of whom it asks listens on the administration socket: when it refuses, look at the journal of that unit
before you try again.

`vilicus status` says how the instance is, and unlocks nothing. What you have to see to comes first, each with the command or
the page that helps, a kill switch that holds among it; then the processes, the certificate, the audit log with the date and the result of the last check of its chain, whether the remote audit
sink takes its records and since when it does not (never where it is), whom the
alerts do not reach, the module files whose migration failed or runs, the events that a module did not take, the members, and the setup. It is of use when something
does not run as well: it waits no longer than about ten seconds for whoever hangs, and says what it could not ask. Only the
Core knows the setup, the members, the alerts and the kill switch, so without it those are not told. On a host without a TPM it also
says, Core or not, what is wrong with the secret the keys are sealed under ("The machine id" above). What it could not look at, or not lately,
is never told as well: a chain that was not checked for two weeks is something to see to, whatever the last check found.

The Gateway says to the Core every few seconds that it takes clients, and what it has as the certificate of the instance. When
the Core hears nothing for 20 seconds, `vilicus status` says that the Gateway does not serve, although systemd has it as active;
systemd ends a Gateway that hangs after half a minute and starts it again. In the first seconds after a start of the Core it
says that it did not hear the Gateway yet, which is nothing to see to.

**"NOBODY CAN UNLOCK"** stands first when `wrappers.db`, which has the wrapped keys of the members, is missing, is not a file the
Core wrote, or is older than the one `core.db` knows. Make no new one and delete nothing: copy the data directory away, then put
back the files of one backup together. `wrappers.db` alone helps only when it is the latest one: an older one is refused.

**"THE FILES HAVE A HOUSEHOLD THAT core.db DOES NOT KNOW"** says that one of the files was put back without the others. Nothing was
lost: put back all files of one backup together. **"THE FIRST MEMBER MAY NOT BE ENROLLED"** says that the Core was stopped as it
stored them, and that `wrappers.db` cannot be read since. Once it can, a restart of `vilicus.target` settles it. Until then keep the
recovery secret that they wrote down.

On a host without a TPM, a secret of the host that is gone, or belongs to another machine id, and a key that does not open under
it stand first, since they may be why the Core does not run. A copy that is missing, and what could not be looked at, are to be seen
to as well. A version of systemd that nobody tried has a section of its own and is nothing to see to: "The machine id" above says
what it means.

- **At a terminal** it shows the setup code and the names of the members. When its output goes anywhere else it says only that
  a code waits, how many members there are, and how many events wait for each module. A script that needs a code makes one: `vilicus bootstrap token`.
- **For a monitor** the status it ends with says whether there is something to see to (the table below): run it every 15 minutes.
  Each call has its entry in the audit log, so a shorter time fills that log for nothing. **Keep the text beside a 5, and look at
  each one:** 5 says that there is something, not what or how bad it is, so a grave fault that joins a small one that you know of
  leaves the status as it was. A script that compares the text with the one before sees the difference.
- **It is answered when the audit log takes no entry either,** and says so; no other command is. It then shows neither the code
  nor a name.

The Core has the chain of the audit log checked once a week by itself, also after the host was off, and tells every adult and
the instance admin once when it is broken. A Core that was taken over can leave that check out, or hide what it found: the
check that counts is `vilicus audit verify`, which asks the audit writer itself.

`vilicus bootstrap token` makes another setup code, and `vilicus bootstrap finish` the admin recovery code ("Setting up a new instance" above). `vilicus admin recover` takes that code
and brings the administrator back.

`vilicus unlock <member>` lets a member unlock their data at the host, so that their passphrase passes no browser and no
Gateway. Root runs it, and the member types. It asks for how many hours, and Enter alone takes what the household proposes;
then it asks for the passphrase of that member, the one they unlock with in the browser. No other one works, not even that
of another adult. Their browser shows what is left of the time, and they can lock there before it is over. The unlock is
that of a browser otherwise: the data is open to every page where the member is signed in, through the Gateway as always.

- The name is the one that `vilicus status` shows at a terminal, written the same way, with quotes when it has a blank in it.
  **Never type a passphrase on the command line:** the history of the shell keeps it, and the journal too with `sudo`. If it
  happened, the member has to change it, in their browser. The same when it was typed as the number of hours, which the
  terminal shows: clear it first.
- After a wrong passphrase the next try at the host waits, a second at first and five minutes at most. The browsers of the
  member do not wait for it. A wait says nothing about the passphrase that was typed: it was not looked at. From the
  fifth wrong one in a row on, the adults have an alert that names the member.
- Every program of the account that you log in with can read what is typed in its terminals, with `sudo` too, and show a
  prompt that looks like this one. Use a login of root at the console, or an account that does nothing else, rather than
  the session where you browse and read mail.
- Ctrl-C after the passphrase was typed does not take it back: the Core may have unlocked by then, and `vilicus status` says
  whether it did.
- It works while the audit writer does not answer, as an unlock in a browser does: the entry comes later.

`vilicus events replay <id>` has a module take an event that it failed on. Modules tell one another what changed; when one of
them fails on such an event each time, Vilicus gives up, tells the instance admin, and goes on with the later ones, so what the
event said is missing in that module. At a terminal `sudo vilicus status` shows the ids of those that wait, with the module that lacks
the event, whose data it is about in general ("a member"), and when it failed last, which is about when that partition was unlocked.
Anywhere else, in the mail of a monitor for example, it shows how many there are for each module, and neither ids nor times.
Nothing of the event is shown.

- Run it once the cause is gone, after an upgrade that mended the module for instance. If the module fails again nothing is lost:
  the event stays, and the command can be run again, as often as you like. An event never has its effect twice, also when the
  command is cut or runs in two terminals. A module that crashes or does not end is out of use from then on in that
  partition, the household's or that member's, until `systemctl restart vilicus.target`, which locks every member. `vilicus status` says so.
- Only what is unlocked can be looked at. When a member is locked, the status does not show what waits there, and the command says
  that the id may be theirs. Have them unlock, and run it again. An unlock by itself does not deliver such an event.
- The effect comes late: the module acts now on what was true then. After a long time, ask the household first.

`vilicus clock acknowledge` ends a suspension of the security delays. It shows why and since when they are
suspended, how the clock moved, and the clock of the host: set that clock right first. How far it moved is not known
where the Core did not run all of that time, and a host that slept looks like one whose clock jumped. An adult can do
the same in Vilicus, where each page says it. If the clock moves again by more than a
minute, or the Core restarts, while the question waits, nothing is acknowledged: run the command again.

`vilicus audit acknowledge` ends the alert that the audit log lost entries, or that another log took its place, which
comes back until then. It shows first what waits, a lost end and a replaced log apart, and covers what it showed. That the log
is not what the remote audit sink was sent has a question of its own, after that:
when the log loses entries again while the question waits, the command says so, and that loss waits for an
acknowledgement of its own. If the Core restarts meanwhile as well, nothing is acknowledged. Either way, run the
command again.

A command ends with one of these:

| Status | What it says |
|---|---|
| 0 | It did what it was asked. For `vilicus status`: there is nothing to see to; a first setup that is under way is nothing of the kind |
| 1 | It did not, for any other reason, "there is nothing to acknowledge" included, a check of the log that could not be made, and one that found the log whole when the Core did not confirm that it has the result |
| 2 | The command line was not understood; the usage comes with it |
| 3 | The chain of the audit log is broken, or the log is not as it was noted, or not as the remote audit sink was sent. `vilicus status` ends with it when the last check found the chain broken, and as long as a difference with the sink is neither explained nor acknowledged |
| 4 | Its caller is not root |
| 5 | `vilicus status`: there is something to see to, however small or grave, or somebody it asks gave no answer. The text says what. `vilicus audit compare-sink`: something in the file of the sink needs an explanation |

When several hold for `vilicus status`, it is 3 before any other, and it is never 0 on a host whose Core gives no answer.

Each command the Core serves has its entry in the audit log, also one it refuses. One that did what it was asked but
could not be recorded says both: the Core sends its entry again by itself. A command that does not reach the Core, one
that is declined at its question for instance, has no entry of its own.

If a command that asked for a secret is killed with `SIGKILL`, the terminal may stay without echo: `stty echo`
brings it back.

## Where Vilicus listens

The Gateway makes no socket. systemd opens those of `vilicus-gateway.socket` (port 443, for browsers and apps),
`vilicus-gateway-content.socket` (port 8443, for external content) and `vilicus-gateway-setup.socket` (port 8444, for the
setup of a new instance) and hands them over; the Gateway does not run without the first.

- **Addresses, unless you say others.** Each time `vilicus.target` starts, `vilicus-gateway-addresses.service` waits for the network of the
  host and has them listen on every private address the host then has: loopback, 10.0.0.0/8, 172.16.0.0/12,
  192.168.0.0/16, 169.254.0.0/16 and fc00::/7. A public address gets none, and the kernel drops what comes from one.
  After the host got another address: `sudo vilicus instance listen --private-addresses`, which looks for them again and
  locks nobody. Add the interface of your overlay network if you named one: without it the command ends that. A fixed address, or
  one the router reserves for this host (a DHCP reservation), avoids it. Of more than 256 addresses the last ones are
  left out, those of a container engine first, and `journalctl -u vilicus-gateway-addresses` has them.
- **Addresses that you say.** Root says them at the host, and nobody can in the web client: a Gateway or a session that was
  taken over cannot open the instance to the internet. `vilicus status` shows where Vilicus listens.

```
sudo vilicus instance listen 10.0.0.10 127.0.0.1
sudo vilicus instance listen --private-addresses tailscale0
sudo vilicus instance listen --private-addresses
```

  With your address in the place of 10.0.0.10. The last line is the way back to every private address. The Gateway starts
  again at once, and the members stay unlocked. What a change ends is said before it does. Then the command looks at what
  the kernel has open for Vilicus: you and every adult are told that, and not what was written. The audit log has each
  change, a refused one too. If Vilicus cannot serve there, the setting from before is put back.
  - *A public address* is refused without `--acknowledge-public-exposure`. With it, whoever is on the internet may reach the
    sign-in page, unless a firewall keeps them out; until the instance has its administrator they are refused, and the
    setup page is never at a public address. `0.0.0.0`, every IPv4 address, and `::`, every address, count as public.
  - *A port that your router forwards* to a private address of this host brings the internet to it without Vilicus knowing.
    While every address is private, the kernel drops what comes from a public one, unless the router puts its own address in
    the place of it: do not count on it. With a public address in the list, nothing is dropped at the private ones either.
  - *An overlay network*, such as Tailscale, is named by its interface, one at most, after the other addresses or after
    `--private-addresses`. Only what comes through that interface reaches its address in 100.64.0.0/10. If this host has
    several such addresses, the command asks for `<address>%<interface>`. An overlay with another private address needs no
    interface: name that address. Open Vilicus once from a device of that network afterwards. A later change that does not
    name the interface ends it.
  - *When the overlay network starts again* its interface may be another one: Vilicus is then not reached there, `vilicus
    status` says so, and `sudo systemctl restart vilicus-gateway` brings it back. Without the interface the Gateway starts all
    the same, 30 seconds later at most. If this host got another address there, run the command again.
  - *An address that this host does not have yet* is taken, and served once it has it. A link-local address of IPv6 (fe80::)
    is not: it means nothing without an interface.
  - *What it writes* is in `/etc/systemd/system`, by a first line that says so, and stays when the package is removed: an
    installation after that listens there again. It does nothing beside a file of yours that says where Vilicus listens or
    whom it lets in, such as those for a reverse proxy below or one of `systemctl edit`: move those away first. Root can
    write such files by hand too, which nobody is told of; `vilicus status` shows what is open then.
  - *When the Core does not run* the command changes nothing. To close Vilicus at once then: `sudo systemctl stop
    vilicus.target`.
- **Port 8443 is for external content**, such as the body of a message: browsers keep apart what they load from two
  ports, so that such content is never on the origin of the client (D139). Both ports are the instance's, under one
  name and one certificate, and no other number will do. When another program of the host has port 8443, the client is
  served without external content and says so: `systemctl status vilicus-gateway-content.socket` then shows a failure.
  This version has no external content to show yet.
- **An interface that is not the household's.** Private is what the source address says, not where it comes from: whoever
  is on the network of any interface of the host can take a private address. On a host with an interface towards the
  provider or another network, name those that may reach the Gateway, the loopback and `lan0` for example, in
  `interfaces.conf` in the directory `/etc/systemd/system/<unit>.d/` of each of the three sockets, before
  `systemctl daemon-reload` and `systemctl restart vilicus.target`:

```
[Socket]
RestrictNetworkInterfaces=lo lan0
```

  Do not write it the other way round, `~wan0`: systemd turns the names into the numbers of the interfaces there are at
  the start, so one that comes later, or is made again as the provider's link is when it dials, would be let in. For the
  same reason `lan0` is shut out if it is made again, until `systemctl restart vilicus.target`.

- **A new instance.** "Setting up a new instance" above is how its setup is opened. Until it has its name the Core makes a temporary one, for the addresses of the host, and
  prints where the setup page is and the SHA-256 fingerprint of that certificate: `vilicus status` shows both. The
  browser warns of it. Compare the two before you go on. Port 443 closes every connection meanwhile.
- **The certificate** is the operator's, and an external tool renews it. As root, with the chain and the key in PEM:

```
install -d -m 0700 /etc/credstore
install -m 0600 fullchain.pem /etc/credstore/vilicus.tls-certificate
install -m 0600 privkey.pem /etc/credstore/vilicus.tls-key
systemctl reload-or-restart vilicus-gateway
```

  These lines are the hook of the renewal too. The last one restarts the Gateway and fails when the pair is not a good
  one; `journalctl -u vilicus-gateway` says why. The members stay unlocked, since the Core goes on.
  To have the key sealed instead, put it in `/etc/credstore.encrypted` with one of these, the first on a host with a TPM and
  the second on one without:

```
systemd-creds encrypt --with-key=tpm2 --name=vilicus.tls-key privkey.pem /etc/credstore.encrypted/vilicus.tls-key
systemd-creds encrypt --with-key=host --name=vilicus.tls-key privkey.pem /etc/credstore.encrypted/vilicus.tls-key
```

  Do not leave `--with-key` out: with a TPM, systemd may then seal the key under the secret of the host as well, and that is
  deleted when the machine id changes ("The machine id" above).
- **HTTPS alone (HSTS).** From when the instance has its administrator, once a browser saw it there with a certificate it trusts, it goes to that
  name over HTTPS alone, for a year after its last visit. Know this before the household uses the instance:
  - *Give Vilicus a name of its own.* The rule is of the name, on every port. Another service there that speaks plain
    HTTP, `http://<the name>:8123` for example, is no longer reached from these browsers. Names below it are not
    concerned, nor are addresses. There is a second reason: browsers send the cookie of a session to every port of its
    name. A cookie alone opens nothing here, since each request is signed by a key of the browser, but it is nobody
    else's to have.
  - *If the certificate expires or is lost,* the browser refuses the instance and offers no way past the warning. No data
    is lost, the Core runs and the host's CLI works. Install a valid certificate for the same name, as above: nothing has
    to be done on the devices. With a private authority, it has to be one they trust. The instance admin and every adult are told
    14 days before (`certificate_alert_lead_time` in `/etc/vilicus/vilicus.toml`), once for each certificate, and the log of the
    Core has it too. Behind a reverse proxy nobody is: watch the expiry there yourself.
  - *After a new installation* open the setup page at the address the Core prints, not at the name: the temporary
    certificate is for the addresses, and these browsers would refuse it at the name.
  - *To end it,* the name has to answer `Strict-Transport-Security: max-age=0` over HTTPS with a valid certificate, and
    each browser has to come once meanwhile. The Gateway has no setting for it: have a reverse proxy put that header in the
    place of its own. A browser can also forget one name in its own settings.
- **Behind a reverse proxy of the same host**, which ends TLS, the Gateway speaks plain HTTP to it on the loopback. Any
  process of the host can then connect there as the proxy does. **Open the proxy to the outside only once the instance
  has its administrator** ("Who comes through the proxy" below). The setup begins at the address of the host, on port 8444, in this mode too, and goes on through the proxy once
  the instance has its name.
  The proxy ends TLS on ports 443 and 8443, both and no other, and has a listener of the Gateway for each. It has to
  pass on the `Host` header of the browser, port included: the Gateway answers for no other host than the instance
  (below), and refuses external content that is not asked for on port 8443, and anything else that is, so a proxy that
  drops the port or mixes the two shows no content rather than the wrong one. nginx passes it on with
  `proxy_set_header Host $http_host;`, Caddy by itself.
  It also has to pass on what comes as it comes, for `/api/v1/changes`: that answer stays open for minutes and says
  now and then that something changed, after 20 seconds of silence at most. A proxy that keeps it back, or ends an
  answer sooner than that, costs no data: the pages then read about every 30 seconds. One that does not even pass the
  head of the answer on also has a request of the member wait, for 5 seconds at most, once in 5 minutes. By their documentation nginx goes by a
  header the Gateway sends, unless `proxy_ignore_headers` has `X-Accel-Buffering`, and Caddy passes such an answer on at
  once.
  *Who comes through the proxy.* The Gateway sees the address of the proxy alone. Until the instance has its administrator it
  goes by the last address of `X-Forwarded-For`, which the proxy adds: when that one is public, the page says so and
  nothing of the setup is served. nginx sends the header with `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`,
  Caddy by itself. Know what this is worth:
  - It stops a mistake, and proves nothing. A proxy that passes on the header of its client, instead of adding the address
    it sees, can be lied to, and then so can Vilicus. It only ever refuses, and lets nobody in: the setup code is still
    asked for.
  - Without the header, or with one that cannot be read, everybody is served as far as the setup code goes. The setup page
    then says that the proxy does not say who comes.
  - Two proxies in a row: the last address is that of the first proxy, which is a private one, so nobody is refused.
  - A device at home that is refused comes from outside in the eyes of the proxy: the router sends it out and back in. Have
    the DNS at home lead the name to the private address of this host, which keeps the traffic at home afterwards too. If
    that is no way out, close the proxy to the internet, leave the header out until the administrator exists, and then
    put it back.

  The answers hold browsers to HTTPS already (HSTS, above), so the proxy adds no such header of its own.
  In `/etc/systemd/system/vilicus-gateway.socket.d/addresses.conf`, which takes the place of the generated file:

```
[Socket]
ListenStream=
ListenStream=127.0.0.1:8080
FileDescriptorName=proxy
IPAddressAllow=
IPAddressAllow=localhost
```

  In `/etc/systemd/system/vilicus-gateway-content.socket.d/addresses.conf`:

```
[Socket]
ListenStream=
ListenStream=127.0.0.1:8081
FileDescriptorName=proxy-content
IPAddressAllow=
IPAddressAllow=localhost
```

  nginx then has `proxy_pass http://127.0.0.1:8080;` in the server on port 443 and `proxy_pass http://127.0.0.1:8081;`
  in the one on port 8443. Neither may add a cookie or a policy to what comes from port 8081.

  Two things the Gateway cannot see here. If the proxy does not serve port 8443, or not from port 8081, the client shows
  a frame with the error of the browser or of the proxy in it: the Gateway knows its own listeners alone. And whichever
  process of the host takes port 8080 or 8081 while the Gateway does not have it gets what the proxy sends there, the
  session cookies and the external content it asks for included (R109). On a host that has other users, or programs you do not trust that far, write two
  free ports below 1024 in the place of both: root alone opens those.

  Then:

```
systemctl daemon-reload
systemctl restart vilicus.target
```

- **By its name.** Once the instance has a name, it answers for `https://<name>` alone, on port 443: the passkeys are
  bound to that name, and a page of another site cannot have its own name lead here. By an address the browser then
  gets "misdirected request" (421), except on port 8444 until the setup ended. Until the instance has a name it is the
  other way round: it is reached by its address, and through a proxy by a private one, and at the name that is to be checked
  there is the mark alone. The Gateway learns the name from
  the Core, so before `vilicus instance create`, and while the Core was never there, any other host gets 503. A new
  name holds from the next `systemctl restart vilicus-gateway`.

## The address filter is required

`IPAddressDeny=` does nothing on a host whose kernel or container cannot attach the filter, and systemd starts
the units all the same. So each start of the Core first runs `vilicus-filter-probe.service`, which has that line,
and `vilicus-filter-witness.service`, which has not: the first must be refused by the kernel when it sends a
datagram to the second, and the second must not hear it. While that fails the Core does not start, and
`journalctl -u vilicus-filter-probe -u vilicus-filter-witness` says why. The check is made again after 1, 2, 4, 8,
15, then every 30 seconds, and the Core starts by itself once it passes. Until then:

- The Core raises no alert: it does not run. `systemctl status vilicus-filter-probe` shows
  `activating (auto-restart)`, and `systemctl list-jobs` the start of the Core that waits.
- `systemctl start vilicus-core` waits as long. Add `--no-block`, or act on the target, which does not wait.

A filter lost while the Core runs is seen at its next start. `systemctl restart vilicus-filter-probe` or a stop of it
restarts or stops the Core, which locks every partition: use `systemctl start`, which makes the check and leaves the
Core alone.

## The egress proxy and the network of the host

- The group `vilicus-audit` opens the socket the audit writer takes entries on. The Core's unit has it; add no user to
  it.
- The group `vilicus-egress` opens the sockets of the proxy. The Core's unit has it; add no user to it. An AI process
  or a plugin neither has it nor sees those sockets: none goes out in this version.
- The proxy asks the DNS servers of `/etc/resolv.conf`, or those behind `systemd-resolved`. After installing or
  removing a manager of that file, `systemd-resolved` or NetworkManager for two, restart the proxy: it does not see a
  directory that was not there when it started.
- A host whose only DNS server is at a loopback or a link-local address, and is not `systemd-resolved`, needs
  another one.

## What the installation makes

- `/var/lib/vilicus`, of `vilicus-core`, mode 0711, and `/var/lib/vilicus/audit`, of `vilicus-audit`, mode
  0700. Without them the Core and the audit writer do not start.
- `/var/lib/vilicus-host`, of root, mode 0700, for the copy of the secret of the host. Without it Vilicus starts, and there is no
  copy. On a host with a TPM it stays empty.
- `/usr/lib/vilicus/vilicus-units`, of root, which nobody else may write.
- `/run/vilicus/peer`, of root, mode 0710 for the group `vilicus-core`, which systemd makes again at each boot
  (`/usr/lib/tmpfiles.d/vilicus.conf`). Without it the Core does not start: `systemd-tmpfiles --create
  /usr/lib/tmpfiles.d/vilicus.conf` brings it back. Add no user to that group: it opens the sockets of the instances.
- No user of the host may be named `va-*` or `vp-*`: systemd would run an instance under it. The installation
  names those it finds.

## The certificate of a push server

The Core gives a notification only to a server with a certificate that this host trusts, one on your own network
included. If yours has a certificate of an authority of your own, put that authority, in PEM, in
`/usr/local/share/ca-certificates/` with a name that ends in `.crt`, and run `update-ca-certificates` as root. The
Core reads the list at each notification, so nothing is restarted. The server must speak TLS 1.3.

## chrony is required

The host's clock must be kept by chrony, with the limits of `chrony/vilicus.conf`, for two reasons.

**The rate.** The Core counts its security delays on a clock whose rate the time daemon sets (D165). A
hostile time server can keep that daemon speeding the clock up, which shortens a delay without any sign of
it. `maxslewrate 500` and `maxdrift 500` bound the two corrections chrony makes, so a delay ends 0.1 % early
at most: a minute and a half for 24 hours, ten minutes for 7 days. `maxslewrate` alone does not do it: with a
time server that ran 5 % fast, the clock of a Debian 13 guest ran 5 % fast under that line alone.
`systemd-timesyncd` has no such setting: it can shorten a delay by about 1.3 %, 18 minutes for 24 hours and
2 hours for 7 days.

A later line of the administrator, a `chrony.conf` that no longer reads `conf.d`, or an option given to chronyd
in `/etc/default/chrony` undoes the limits without a word. `/usr/lib/vilicus/clock-check`, run as root, warns of
each, of a chrony that does not run, and of files changed since it started, which it has not read: restart
chrony once the limits are installed or changed, then run the check. Nothing repeats the check later.

**A large offset.** Under these limits chrony corrects 1.8 seconds in an hour: ten minutes take two weeks, and an
hour takes 83 days. Debian's configuration sets the clock at once only for an offset above a second in the first
three updates after chrony starts. For one found later, run `chronyc makestep` as root. This shortens no
security delay. But when the step is above 60 seconds and a security delay is pending, the Core doubts its
clocks: the delays and tier 2 are suspended, and every adult is alerted, until an adult acknowledges it in Vilicus or root runs `vilicus clock acknowledge` (D165).

**The start.** `vilicus-clock-wait.service` has the Core wait at the first start after a boot until chrony
has set the clock, for 60 seconds at most, so that a host without a battery-backed clock does not start in the
past. On a host without network the Core starts a minute later, once for each boot, on the clock the host has.
The host's own timers that follow `time-sync.target` wait with it. Without chrony it does not wait.
`systemd-time-wait-sync.service` must stay disabled: it waits for `systemd-timesyncd`, without a bound.
