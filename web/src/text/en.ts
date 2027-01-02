import type { ErrorMessageKey } from "../api/client-api.generated.ts";
import type { Message } from "./message.ts";

/** The texts in English, which say what keys and places there are. web/README.md says how they are written. */
export const en = {
  "name": "Vilicus",
  "page.title": "{page:text} - Vilicus",
  "page.loading":
    "Vilicus is loading. If this page does not change, reload it. It needs JavaScript and an up-to-date browser.",
  "page.not_found": "Page not found",
  "not_found.explanation": "There is nothing at this address.",
  "not_found.home": "Go to the home page",
  "instance.asking": "One moment",
  "instance.asking.explanation": "Waiting for Vilicus to answer.",
  "instance.not_set_up": "Setup is not finished",
  "instance.not_set_up.explanation":
    "Vilicus has no administrator yet. The person who installed it has to finish the setup: on the server, “sudo vilicus status” says how.",
  "setup.code_needed": "Set up Vilicus",
  "setup.code_needed.explanation":
    "Vilicus is installed and nobody administers it yet. A code that only the server shows proves that it is yours. If you did not install Vilicus, close this page.",
  "setup.step.command": "In a terminal on the server, run this command:",
  "setup.command.status": "sudo vilicus status",
  "setup.command.token": "sudo vilicus bootstrap token",
  "setup.command.restart": "sudo vilicus bootstrap restart",
  "setup.command.certificate":
    "sudo install -D -m u=rw,go= fullchain.pem /etc/credstore/vilicus.tls-certificate",
  "setup.command.key": "sudo install -D -m u=rw,go= privkey.pem /etc/credstore/vilicus.tls-key",
  "setup.command.gateway": "sudo systemctl reload-or-restart vilicus-gateway",
  "setup.step.fingerprint":
    "It shows a SHA-256 fingerprint. The certificate of this page has to have the same one. If they differ, stop here: this page is not your server’s.",
  "setup.fingerprint.how": "How do I find it?",
  "setup.fingerprint.where":
    "The warning beside the address of this page leads to its certificate, and the fingerprints are among its details.",
  "setup.fingerprint.compare": "Compare all of it. Colons and capitals do not matter.",
  "setup.fingerprint.chrome":
    "Chrome shows two, in small letters and without colons. Take the one of the certificate, not of the public key.",
  "setup.fingerprint.firefox": "Firefox cuts it short: click it to see all of it.",
  "setup.step.code": "It shows a setup code. Type it below.",
  "setup.code": "Setup code",
  "setup.code.hint": "Capitals, spaces and hyphens do not matter. The code works once, and the server says for how long.",
  "setup.open_it": "Start the setup",
  "setup.trying": "Checking the code.",
  "setup.code_in_doubt":
    "Vilicus did not answer. Try again. If it then says that the code was already used, ask the server for a new one: sudo vilicus bootstrap token",
  "setup.hand": "Have these at hand",
  "setup.hand.name": "A name for Vilicus, such as home.example.org, and a certificate for it. The next page says where to get them.",
  "setup.hand.device": "The device you will administer Vilicus with, with a screen lock or a security key.",
  "setup.hand.phone":
    "A phone with an app that shows notifications, or a notification server of your own. Vilicus needs a way to alert you when no page is open.",
  "setup.hand.paper": "Pen and paper for two codes that are shown once.",
  "setup.proxy_silent":
    "Your reverse proxy does not say where a visitor comes from, so Vilicus cannot turn away those from the internet. Keep the proxy closed to the internet until Vilicus has its administrator.",
  "setup.admin_needed": "Create your passkey",
  "setup.admin_needed.explanation":
    "You become the administrator with it. This browser alone can go on with the setup. Your device now makes a passkey, which you sign in with from now on. There is no password.",
  "setup.swap_accepted":
    "This host has swap that is not encrypted, or not known to be. Somebody accepted at the server that Vilicus starts with it, so keys and open data can end up readable on its disk. At the server, “sudo vilicus status” says what was accepted.",
  "setup.admin.before": "Before you go on",
  "setup.admin.browser":
    "Use the browser you will administer Vilicus with, and no private window. Vilicus will know this browser, and no other yet.",
  "setup.admin.device": "Your device asks for your fingerprint, your face or its PIN.",
  "setup.admin.server":
    "Stay near the server, or connected to it. The next step is there, and until it is done nothing replaces a lost passkey.",
  "setup.admin.make": "Create my passkey",
  "setup.admin.not_given":
    "Your device made no passkey. You cancelled, it took too long, or this device cannot keep one. Try again, or with a security key.",
  "setup.admin.no_storage":
    "This browser keeps nothing for Vilicus, so you could not sign in with it. Leave the private window, or allow this site to keep data, then reload this page.",
  "setup.admin.in_doubt":
    "Vilicus did not answer, and may have stored nothing. Reload this page. If it offers to create the passkey again, do so, and delete the first one from your device.",
  "setup.admin_made": "Go to the server now",
  "setup.admin_made.explanation": "Vilicus has its administrator. Nothing replaces a lost passkey before the next step is done.",
  "setup.made.sign_in": "The server first has you check your passkey in a private window. Close every tab of Vilicus here, this one too. At the end, it has you sign in with this browser: open the address of Vilicus in a new tab, and reload it there with the browser’s own button, with the Shift key held if you have one. That gets rid of an old page your browser may have kept.",
  "setup.made.refused": "Vilicus does not accept your passkey",
  "setup.made.refused.explanation":
    "This instance has one administrator, and the server did not confirm yet who that is. If you made this passkey, somebody else may have put theirs in its place: do not go on with this setup. On the server, “sudo vilicus status” says what to do.",
  "setup.server": "Go on at the server",
  "setup.server.explanation":
    "One step is left at the server, and it comes before all others. It checks that you are the administrator, and gives you the admin recovery code: without it, nothing replaces a lost passkey.",
  "setup.signed_in.explanation":
    "The server only waits for you to sign in here, and you just did. Go on with the command there. If it does not run any more, run it again: it asks for nothing else.",
  "setup.number": "Type this number at the server",
  "setup.number.explanation": "The command that runs at the server asks for the number this page shows. Then it shows you the admin recovery code.",
  "setup.number.words": "{number:text}",
  "setup.number.not_asked":
    "If the server does not ask for a number, or refuses this one, do not go on: run the command again there. Give this number to nobody.",
  "setup.destination": "Choose where Vilicus alerts you",
  "setup.destination.explanation":
    "The admin recovery code is good. Vilicus now needs a way to alert you when no page is open, for example before its certificate ends.",
  "alerts.app": "Get the alerts on your phone",
  "alerts.app.install": "Install the app ntfy on your phone. It is free, and it is in the app stores.",
  "alerts.app.subscribe": "In the app, add a subscription to this topic:",
  "alerts.app.subscribe.own": "In the app, add a subscription to this topic, and choose your own server there:",
  "alerts.app.allow": "Let the app show notifications when the phone asks.",
  "alerts.topic": "Topic",
  "alerts.topic.words": "{topic:text}",
  "alerts.topic.secret":
    "Vilicus made this topic up for you. Keep it to yourself: whoever knows it sees when Vilicus alerts you. The notifications do not say what about.",
  "alerts.server": "Which server carries the notifications?",
  "alerts.server.explanation": "It carries them from Vilicus to your phone. It sees when Vilicus alerts you, and not what about.",
  "alerts.server.app": "ntfy.sh, the server of the app",
  "alerts.server.app.explanation":
    "A server on the internet: it also learns the address of your internet connection. Nothing to install at home.",
  "alerts.server.home": "A server of my own, at home",
  "alerts.server.own": "A server of my own, on the internet",
  "alerts.server.own.explanation": "A server of your own is the better choice if you have one. It has to understand what ntfy understands, over HTTPS with TLS 1.3.",
  "alerts.host": "Name of the server",
  "alerts.token": "Access token, if the server asks for one",
  "alerts.home": "Name your server first",
  "alerts.home.explanation":
    "Vilicus reaches nothing on your own network but the servers you name. If you did it already, go on.",
  "alerts.home.name": "Name a server on my network",
  "alerts.send": "Send a test",
  "alerts.trying": "One moment. This can take half a minute.",
  "alerts.sent_in_doubt":
    "Vilicus did not answer. If the notification arrives, go on here. Otherwise go back and send another test.",
  "alerts.arrived": "What does the notification show?",
  "alerts.arrived.explanation":
    "A test is on its way to your phone. It ends with 8 letters and digits in brackets. They are good for 10 minutes.",
  "alerts.reference": "The 8 letters and digits",
  "alerts.check": "Check",
  "alerts.nothing": "Nothing arrived?",
  "alerts.nothing.explanation":
    "Compare the topic in the app with the one of Vilicus, letter by letter. Look whether the phone lets the app show notifications. Then send another test.",
  "alerts.nothing.back": "Go back and send another",
  "alerts.kept_in_doubt": "Vilicus did not answer. Reload this page: it says whether this step is done.",
  "alerts.changed_in_doubt":
    "Vilicus did not answer. Go back to your account: it says since when alerts go where they go.",
  "alerts.back": "Go back",
  "alerts.confirm":
    "Vilicus sends a test there. Once it has arrived, alerts for you go there, and no longer to the place before.",
  "alerts.confirm.token": "With the access token you typed.",
  "alerts.lost_phone": "If you lost the phone that gets your alerts, choose another place for them.",
  "alerts.change": "Change where Vilicus alerts you",
  "alerts.change.explanation": "Alerts go where they went until now, until the test has arrived at the new place.",
  "alerts.keep": "Change nothing",
  "setup.destination_again": "Do your alerts still reach you?",
  "setup.destination_again.explanation":
    "You came back with the admin recovery code. Vilicus still alerts you where it did before, perhaps on a phone you lost. Check that place, or choose another one. You can use everything else meanwhile.",
  "setup.destination_again.else": "Or first",
  "alerts.there": "The place where your alerts go now",
  "alerts.there.explanation": "Vilicus sends a test there. If it reaches you, type what it shows.",
  "alerts.there.send": "Send a test there",
  "alerts.there.other": "Choose another place",
  "alerts.there.nothing":
    "The phone may be lost, or its push server may be away. Go back to try again, or to choose another place. You can also do this later: Vilicus keeps trying to alert you at the place there is.",
  "setup.secret": "Write down the backup secret",
  "setup.secret.explanation":
    "Backups of Vilicus are encrypted. This secret alone opens them if the server is lost, so it has to be somewhere else than on the server.",
  "setup.secret.paper": "Have pen and paper ready. Vilicus shows the secret once, and asks for parts of it afterwards.",
  "setup.secret.what_for": "Nobody can give it back to you. Without it, no backup can be restored.",
  "setup.secret.not_admin_code": "It is another code than the one the server showed you. Write on the paper which is which.",
  "setup.secret.show": "Show the backup secret",
  "setup.secret.write": "Backup secret",
  "setup.secret.words": "{secret:text}",
  "setup.secret.once": "Write all of it down. Do not take a photo and do not save it on this device. If you leave this page now, Vilicus makes another secret, and this one is good for nothing.",
  "setup.secret.written": "I wrote it down",
  "setup.secret.type": "Type these groups from your paper",
  "setup.secret.group": "Group {group:number}",
  "setup.secret.confirm": "Check",
  "setup.secret.see_again": "Show the secret again",
  "setup.secret.trying": "One moment. This can take a few seconds.",
  "setup.secret.in_doubt":
    "Vilicus did not answer. Reload this page. If it offers to show a backup secret again, the one on your paper is good for nothing: start again with a new one.",
  "setup.finished": "Vilicus is set up",
  "setup.finished.explanation":
    "The administrator, the alerts and the backup secret are ready. Next comes the first member of the household.",
  "setup.second_passkey":
    "You have one passkey. If you lose it, the admin recovery code is the only way back. A second passkey on another device would be a safer one. You can add it under “Your account”.",
  "recovery.title": "Come back as the administrator",
  "recovery.explanation":
    "This page is for the administrator of Vilicus who lost their passkey. If that is not you, close it.",
  "recovery.code_never_here": "Never type the admin recovery code on this page. It is typed at the server only.",
  "recovery.command": "sudo vilicus admin recover",
  "recovery.step.code": "There, type the admin recovery code from your paper.",
  "recovery.step.token": "The server then shows an admin token. Type that token here.",
  "recovery.token": "Admin token",
  "recovery.token.hint":
    "It has groups of four characters. Capitals, spaces and hyphens do not matter. It works once, and the server says for how long. If you already typed it in this browser, type it again.",
  "recovery.token.give": "Go on",
  "recovery.token.trying": "Checking the token.",
  "recovery.token.is_code":
    "That looks like the admin recovery code. It was not sent. Type it at the server only, which then gives you a token for this page.",
  "recovery.token.mistyped":
    "This is not an admin token: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "recovery.token.refused":
    "This is not a token Vilicus is waiting for. On the server, “sudo vilicus admin recover” gives you one.",
  "recovery.token.expired": "This token no longer works. On the server, “sudo vilicus admin recover” gives you a new one.",
  "recovery.token.used":
    "This token was already used, and each works only once. On the server, “sudo vilicus admin recover” gives you a new one. If somebody else used this one, that also shuts them out.",
  "recovery.too_many_tries":
    "Too many tries came from the address of this device. Wait half a minute, then try again. The token stays good meanwhile.",
  "recovery.ended":
    "This browser can no longer make the passkey: it waited too long, or a new token was made. On the server, “sudo vilicus admin recover” gives you a new token.",
  "recovery.in_doubt": "Vilicus did not answer. Try again.",
  "recovery.passkey.in_doubt":
    "Vilicus did not answer, so it is not known yet whether your new passkey is stored. Try again: Vilicus then looks at this same passkey, and you make no other.",
  "recovery.passkey.not_known":
    "It is not known whether your new passkey is stored. On the server, “sudo vilicus status” says whether the administrator came back. In both cases go on with “sudo vilicus admin recover” there, with the same code: it gives you a new token.",
  "recovery.passkey": "Create your new passkey",
  "recovery.passkey.former":
    "Once it is stored, all your former passkeys stop working, and you are signed out everywhere. The adults of the household are told. A device that still has a former one may offer you both: take the newer, and delete the older.",
  "recovery.passkey.browser":
    "Use the browser you will administer Vilicus with, and no private window.",
  "recovery.made.explanation":
    "Your new passkey is stored, and the former ones no longer work. You can do nothing else in Vilicus until the server has checked that it is you. Your admin recovery code still works until the server gives you the next one.",
  "recovery.server.explanation":
    "One step is left at the server, and it comes before all others. It checks that it is you, and gives you the next admin recovery code. The one you have works until then. If somebody else may have read it, do this at once.",
  "check.title": "Check your passkey",
  "check.explanation":
    "This page is for the command “sudo vilicus bootstrap finish”, while it runs at the server. Open it in a private window, and use the passkey you created for Vilicus. You do not sign in here.",
  "check.use": "Use my passkey",
  "check.number": "This passkey is the administrator’s. Type this number at the server now:",
  "check.number.for_whom": "Give it to nobody. Then close this window.",
  "check.known_browser":
    "This browser already knows Vilicus, so the check would prove nothing. Close every private window, open a new one, and go to this address there.",
  "check.not_given":
    "This window gave no passkey. You cancelled, it took too long, or it does not have your passkey. Try again, or on a device that has it.",
  "check.refused":
    "This is not the administrator’s passkey. If it is the one you created for this Vilicus, somebody else may have put theirs in its place: do not go on. If you took another one by mistake, use the right one here.",
  "replace.open": "Replace the admin recovery code",
  "replace.title": "Replace the admin recovery code",
  "replace.explanation": "Do this if its paper is lost, or if somebody else may have read it.",
  "replace.works_until": "The code there is works until the server has made the next one. Finish at the server right after this.",
  "replace.server": "You need a terminal at the server, and pen and paper.",
  "replace.hand": "Your passkey confirms it, and the adults of the household are told.",
  "replace.ask": "Ask for a new code",
  "replace.keep": "Keep the code",
  "replace.confirm": "The server makes another admin recovery code, and the one there is then stops working.",
  "setup.command.finish": "sudo vilicus bootstrap finish",
  "setup.name_needed": "Name Vilicus",
  "setup.name_needed.explanation":
    "This browser alone can now set up Vilicus. The household will open Vilicus at a name, with a certificate that browsers accept. An address in numbers is not enough: passkeys need a name.",
  "setup.name": "Name of this Vilicus",
  "setup.name.hint": "A whole name, such as home.example.org, without a port.",
  "setup.name.understood": "Vilicus will be at https://{host:text}",
  "setup.names.which": "Which name can I use?",
  "setup.names.dns": "A free name from a dynamic DNS service",
  "setup.names.dns.explanation":
    "The service gives you a name below its own. A program on the server gets the certificate and renews it through the DNS (DNS-01), so nothing has to be open to the internet.",
  "setup.names.private": "A name of your private network",
  "setup.names.private.explanation":
    "An overlay network, such as Tailscale, can give the server a name and its certificate. Each device of the household then has to join that network.",
  "setup.names.private.android":
    "Android has room for one VPN at a time. The app of that network and the tunnel of Vilicus cannot run together.",
  "setup.names.private.listen":
    "This version of Vilicus does not answer yet on the addresses of such a network that begin with 100.64 to 100.127. A later one will, once you name the interface with “vilicus instance listen”.",
  "setup.names.authority": "A name of your own, with your own authority",
  "setup.names.authority.explanation":
    "You make the certificate yourself, for a name that the DNS of your home knows. You then have to install your authority on every phone and every computer of the household.",
  "setup.source": "Where does the certificate come from?",
  "setup.source.files": "From files on the server",
  "setup.source.files.explanation":
    "You put the certificate and its key on the server. No key goes through this page.",
  "setup.source.proxy": "From a reverse proxy",
  "setup.source.proxy.explanation":
    "Your proxy has the certificate. You watch yourself that it does not expire: Vilicus does not see it. The encryption that also resists a future quantum computer ends at the proxy, if the proxy offers it at all.",
  "setup.name.before": "Before you take this name",
  "setup.name.keep":
    "Choose one you will keep. Passkeys belong to a name: with another one, everybody would have to register theirs again.",
  "setup.name.https":
    "Once the setup is finished, browsers open this name over HTTPS alone, on every port, for a year after each visit.",
  "setup.name.others":
    "So it has to be the name of Vilicus alone. Another service there could no longer be opened over plain HTTP. One over HTTPS, on another port, would be sent the sessions of Vilicus.",
  "setup.name.expiry":
    "If the certificate expires or is lost, browsers keep the household out until there is a new one, and offer no way around it.",
  "setup.name.use": "Use this name",
  "setup.name.another": "Choose another name",
  "setup.name_in_doubt":
    "Vilicus did not answer, and may have done it all the same. Reload this page. If it is gone, open Vilicus at its name.",
  "setup.name_chosen": "Check the name",
  "setup.name_chosen.explanation":
    "Vilicus takes this name once this browser has reached it there. Until then you can choose another.",
  "setup.certificate": "The certificate",
  "setup.files.explanation": "On the server, in the folder that has the two files:",
  "setup.files.certificate": "Copy the certificate. Its file also needs those that lead to its authority.",
  "setup.files.key": "Copy its key.",
  "setup.files.restart": "Have Vilicus read them.",
  "setup.files.renewal": "Have the program that renews the certificate do these three steps each time.",
  "setup.proxy.ports": "The proxy serves the name on ports 443 and 8443, and passes each on to its own port of Vilicus.",
  "setup.proxy.host": "It leaves the Host header as the browser sent it, with its port.",
  "setup.proxy.closed": "It stays closed to the internet until the setup is finished.",
  "setup.proxy.guide":
    "The README of the package, in /usr/share/doc/vilicus, has the settings of Vilicus and of the proxy.",
  "setup.finding.behind_proxy": "Vilicus waits for your proxy, and does not see its certificate.",
  "setup.finding.ready": "Vilicus has a certificate for this name, valid until {until:instant}.",
  "setup.finding.own_authority":
    "Its authority is not vouched for by anybody else. That is fine for one of your own: a device accepts it once you have installed the authority there.",
  "setup.finding.missing": "Vilicus has no certificate yet.",
  "setup.finding.incomplete": "One of the two files is missing: Vilicus needs the certificate and its key.",
  "setup.finding.unreadable": "Vilicus cannot read these files as a certificate and its key, in the PEM format.",
  "setup.finding.other_key": "The key does not belong to this certificate.",
  "setup.finding.other_name": "The certificate is for another name.",
  "setup.finding.expired": "The certificate has expired.",
  "setup.finding.not_yet_valid": "The certificate is not valid yet. Check the clock of the server too.",
  "setup.finding.chain_incomplete":
    "The file has the certificate alone. It also needs the one of the authority that gave it, often in a file called fullchain.pem.",
  "setup.finding.refused":
    "Vilicus cannot use this certificate. On the server, “journalctl -u vilicus-gateway” says why.",
  "setup.check": "The check",
  "setup.check.explanation":
    "This browser now goes to Vilicus at its name. It gets there only if the name leads to the server and it accepts the certificate.",
  "setup.check.proxy":
    "Behind a proxy, this checks the certificate of the proxy, and not the way between the proxy and Vilicus.",
  "setup.check.browser":
    "Use a browser in which you never accepted a warning for this name: it would accept a wrong certificate too.",
  "setup.check.device":
    "Open https://{host:text} on a second device as well. For now it shows an error of Vilicus, and that is right. A warning about the certificate is not.",
  "setup.check.run": "Check and take this name",
  "setup.checking": "Going to Vilicus at its name.",
  "setup.check.not_yet": "Vilicus is not ready for this name yet. Look at what it says about the certificate, then try again.",
  "setup.not_reached":
    "This browser did not reach Vilicus at its name. Open the address in a new tab to see why. If it warns you, the certificate is not one it accepts. If it finds nothing, the name does not lead to the server.",
  "setup.address": "https://{host:text}",
  "setup.too_many_tries.at_name":
    "Too many tries were made on this page. If your reverse proxy is open to the internet, close it until the setup is finished. Then wait half a minute, and try again.",
  "setup.named": "Vilicus has its name",
  "setup.named.explanation": "The setup goes on there, and this page is no longer needed. Its temporary certificate is gone.",
  "setup.moved.code": "On the server, make a new setup code:",
  "setup.moved.open": "Then open Vilicus at its name and type the code there:",
  "setup.moved.devices": "If a device of the household warns you about the certificate there, do not go on past the warning.",
  "setup.moved.lost": "If no browser opens that page any more, this command lets you begin again with another name:",
  "instance.unreachable": "Vilicus is not answering",
  "instance.unreachable.explanation":
    "Check that this device is on the household network and that the server is on.",
  "instance.unavailable": "Vilicus is not available",
  "instance.failed": "Something went wrong",
  "instance.asks_again": {
    by: "seconds",
    cases: {
      one: "This page tries again by itself after {seconds:number} second.",
      other: "This page tries again by itself after {seconds:number} seconds.",
    },
  },
  "passkey.name.administration": "Administration ({host:text})",
  "passkey.name.member": "Member - {name:text} ({host:text})",
  "passkey.of_administration": "The passkey you chose is the one for the administration. Yours as a member begins with “Member”. Try again with that one.",
  "passkey.of_member": "The passkey you chose is yours as a member. The one for the administration begins with “Administration”. Try again with that one.",
  "sign_in.two": "You have two passkeys here. The one that begins with “Member” and your name is yours in the household. The one that begins with “Administration” only administers Vilicus.",
  "action.administer": "Administer Vilicus",
  "notice.one_passkey": "You have only one passkey",
  "notice.one_passkey.why":
    "If you lose it, or if Vilicus refuses it because it has changed, you cannot sign in any more, and this version of Vilicus cannot let you in again yet. With a second one on another device you go on.",
  "notice.one_passkey.why.administrator":
    "If you lose it, or if Vilicus refuses it because it has changed, you cannot sign in any more without the server and the code on your paper. With a second one on another device you go on.",
  "notice.one_passkey.go": "Add a second passkey",
  "notice.no_destination": "Alerts do not reach you",
  "notice.no_destination.why":
    "For more than a day, Vilicus has had no place where it can alert you when no page is open. If somebody else used your account, you would not learn of it.",
  "notice.no_destination.go": "Choose where Vilicus alerts you",
  "profile.title": "Your account",
  "profile.trying": "One moment.",
  "profile.back": "Back to your account",
  "profile.passkeys": "Your passkeys",
  "profile.passkey.since": "Passkey added on {when:instant}",
  "profile.passkey.synced": "The service that keeps it for you may copy it to your other devices.",
  "profile.passkey.bound": "It stays on the device or the security key it was made on.",
  "profile.passkey.used": "Last used to sign in on {when:instant}",
  "profile.passkey.unused": "Not used to sign in yet",
  "profile.passkey.remove": "Remove this passkey",
  "profile.add": "Add a passkey",
  "profile.add.how":
    "Your browser asks where the new one is to be kept: choose another device or a security key. Then you confirm it with a passkey that you have already.",
  "profile.add.held": "The device you chose has a passkey of yours already. Choose another one.",
  "profile.add.confirm": "If you confirm, whoever has the new passkey signs in as you.",
  "profile.add.confirm.with":
    "Use a passkey that you had before, not the new one. If you do not confirm, the new one opens nothing, and you can delete it from your device.",
  "profile.add.done": "You can sign in with the new passkey now.",
  "profile.add.not_done": "The new passkey opens nothing: delete it from the device it is on.",
  "profile.add.in_doubt":
    "Go back to your account: if the new passkey is in the list, it is good. If not, it opens nothing: delete it from the device it is on.",
  "profile.remove.confirm": "If you confirm, this passkey no longer signs you in:",
  "profile.remove.confirm.sessions":
    "You are then signed out everywhere else. What is unlocked stays unlocked until its time is over.",
  "profile.remove.confirm.with":
    "Confirm with a passkey that you keep, not with this one: it shows that you still have it.",
  "profile.remove.done": "It opens nothing any more: delete it from your device too.",
  "profile.remove.not_done": "This passkey is still good. Do not delete it from your device.",
  "profile.remove.in_doubt":
    "Do not delete it from your device yet. Go back to your account: as long as it is in the list, it is good.",
  "profile.devices": {
    by: "devices",
    cases: {
      one: "{devices:number} browser is paired with your account.",
      other: "{devices:number} browsers are paired with your account.",
    },
  },
  "profile.passphrase": "It unlocks your data. If somebody may know it, change it now.",
  "profile.passphrase.locked": "To change it, unlock your data first, on the home page.",
  "profile.passphrase.not_admitted":
    "You cannot change it yet. It will be possible once you have what the household shares: “Adults who were added” says how far that is.",
  "profile.passphrase.not_admitted.meanwhile":
    "If you fear that somebody knows it, have another adult suspend your account on the server. Then nobody can sign in as you, and neither can you. Your data stays. This version of Vilicus cannot end a suspension yet.",
  "profile.destination": "Your alerts",
  "profile.destination.none": "There is no place where Vilicus can alert you.",
  "profile.destination.server": "Vilicus alerts you through this server:",
  "profile.destination.failing": "The last alert did not arrive there.",
  "profile.destination.since": "Since {when:instant}",
  "profile.destination.changed":
    "Alerts go where the test arrived from now on. If that is another place than before, one last alert goes to the one before.",
  "profile.language.everywhere": "It changes on all your devices, and for the alerts too.",
  "passphrase.title": "Change your passphrase",
  "passphrase.known": "Could somebody else know the one you have now?",
  "passphrase.known.no": "No, I just want another one",
  "passphrase.known.yes": "Yes, or I am not sure",
  "passphrase.known.choose": "Say first whether somebody else could know it.",
  "passphrase.keys.why": "Another passphrase alone is not enough then: Vilicus changes your key too.",
  "passphrase.keys.paper": "You get a new recovery secret. Have pen and paper ready.",
  "passphrase.keys.locks":
    "Your data is locked, and you are signed out everywhere else. You unlock it with the new passphrase.",
  "passphrase.keys.copies":
    "Whoever has a copy of the server from before still opens what was in it, with the passphrase of that time.",
  "passphrase.current": "The passphrase you have now",
  "passphrase.next": "The new one",
  "passphrase.chosen": "New passphrase",
  "passphrase.paper": "Write down your new recovery secret",
  "passphrase.paper.why": "It takes the place of the one on your paper. Nothing has changed yet.",
  "passphrase.paper.former":
    "Keep the paper from before until this page says that the change is done. Then it opens nothing any more, and you destroy it.",
  "passphrase.paper.once":
    "Write all of it down by hand. Do not take a photo, do not print it and do not save it on this device. If you leave this page now, nothing changes, and this secret is good for nothing.",
  "passphrase.confirm":
    "If you confirm, the new passphrase unlocks your data, and the one from before no longer does.",
  "passphrase.confirm.keys":
    "Your key changes too: then the paper you just wrote is the good one, and the one from before opens nothing. Keep both until this page says that it is done.",
  "passphrase.confirm.locks": "Your data is then locked, and you are signed out everywhere else.",
  "passphrase.done": "Use the new passphrase from now on.",
  "passphrase.done.keys":
    "The new paper is the good one. Destroy the one from before: it opens nothing any more. Your data is locked: unlock it on the home page, with the new passphrase.",
  "passphrase.not_done": "Your passphrase is still the one from before.",
  "passphrase.not_done.keys":
    "This change was not made. Cross out the paper you wrote for it: it opens nothing. Keep the one you had. If your data is locked now, unlock it with the passphrase you had. Files that are damaged, or a server without room for a copy of them, can be the reason: another passphrase alone needs no copy.",
  "passphrase.in_doubt": "Lock your data and unlock it: the passphrase that works is the one that counts.",
  "passphrase.in_doubt.keys":
    "Keep both papers. Lock your data and unlock it: if the new passphrase works, the new paper is the good one. If the one from before works, so does the paper from before.",
  "passphrase.over":
    "Your data was locked, so the change you began here was not made. If you wrote a new secret down for it, cross that one out. If you changed your passphrase in another window, what that window says counts.",
  "passphrase.paper.over":
    "The secret you were shown here is good for nothing any more: this took too long, Vilicus was restarted, or you began again in another window. Cross it out. Nothing was changed here. Start again.",
  "passphrase.known.no.keys":
    "Your key stays the same. So if somebody does have a copy of the server and the passphrase you have now, they can open your data with them, what you add later too.",
  "member.unlocked": "This version of Vilicus has nothing more to show yet.",
  "member.unlocked.until": "Your data is unlocked until {until:instant}. When the server restarts, it locks earlier.",
  "member.no_household": "You have your own data. What the household shares is not open to you yet: the adults have at least a day to refuse you first. “Adults who were added” says how far it is.",
  "member.locked": "Your data is locked",
  "member.locked.explanation": "Your passphrase unlocks it, for as long as you choose. Until then, nobody can read it or change it, and what Vilicus does for you with it waits. Alerts reach you all the same.",
  "unlock.how_long": "Unlocked for",
  "unlock.hours": {
    by: "hours",
    cases: { one: "{hours:number} hour", other: "{hours:number} hours" },
  },
  "unlock.minutes": {
    by: "minutes",
    cases: { one: "{minutes:number} minute", other: "{minutes:number} minutes" },
  },
  "unlock.proposed": "(proposed)",
  "unlock.give": "Unlock",
  "unlock.change": "Set this time from now on",
  "unlock.trying": "One moment: Vilicus checks your passphrase.",
  "unlock.in_doubt": "Vilicus did not answer. Your data may be unlocked all the same: reload this page to see.",
  "unlock.another": "Choose another time",
  "unlock.keep": "Leave it as it is",
  "unlock.sign_out": "When you sign out, your data stays unlocked until its time is over, so that Vilicus can go on working for you. “Lock now” ends that at once, in all your browsers.",
  "window.left.hours": "Your data is unlocked for {hours:number} h {minutes:number} min.",
  "window.left.minutes": "Your data is unlocked for {minutes:number} min.",
  "window.over": "The time is over: your data is being locked.",
  "window.unknown": "Your data may be unlocked. You can lock it without your passkey.",
  "window.locked_here": "You locked your data. Whether you unlocked it in another browser since, this page learns once you show your passkey.",
  "window.lock": "Lock now",
  "window.in_doubt": "Vilicus did not answer. Your data may still be unlocked: try again.",
  "setup.other_household": "The files on the server do not belong together",
  "setup.other_household.explanation": "They have the keys of a household that Vilicus does not know. This happens when only a part of a backup was put back. Nothing was lost, and nobody can be added now. Put back all files of one backup together, then restart Vilicus.",
  "sign_in.unsettled": "A member was being added in this browser, and Vilicus has not said yet that it ended well. If you administer Vilicus, open the administration first: it shows how to go on. If it offers to add the first member again, throw away the paper with the member’s recovery secret and delete the passkey that begins with “Member”: both are good for nothing. If it does not offer that, or if somebody else administers Vilicus, sign in with the other button. If Vilicus refuses your passkey there, nothing was stored, and the same goes for both.",
  "sign_in.unsettled_alone": "Vilicus has not told this browser that adding you as a member ended well. Try to sign in. If Vilicus refuses your passkey, nothing of yours was stored. If somebody at the server is checking this with you, tell them that it was refused. Then throw away the paper with the recovery secret, if you wrote one, and delete the passkey that begins with “Member”: both are good for nothing.",
  "enroll.start": "Add the first member",
  "enroll.not_now": "Not now",
  "enroll.begin": "Add the first member",
  "enroll.begin.explanation": "So far there is an account that administers Vilicus, and nobody who lives with it. If you are both, make an account for yourself now, in this browser.",
  "enroll.name": "The name the others will know you by",
  "enroll.name.hint": "It need not be your real name. Whoever has the server can read it.",
  "enroll.language": "Your language",
  "enroll.language.french": "Français",
  "enroll.language.english": "English",
  "enroll.before": "Before you go on",
  "enroll.before.time": "It takes about ten minutes. Have pen, paper, your phone and a dictionary ready.",
  "enroll.before.ends": {
    by: "idle",
    cases: {
      one: "It ends by itself after {idle:number} minute without a step, and after {whole:number} minutes in all. Then nothing is kept, and you start again.",
      other: "It ends by itself after {idle:number} minutes without a step, and after {whole:number} minutes in all. Then nothing is kept, and you start again.",
    },
  },
  "enroll.before.two": "You make a second passkey. It begins with “Member” and this name, the one you have begins with “Administration”.",
  "enroll.before.administration": "The session of the administration ends. You can open it again from the sign-in page.",
  "enroll.ask": "Go on",
  "enroll.confirm.name": "This is the first member of the household:",
  "enroll.confirm.language": "They read Vilicus in this language: {language:text}.",
  "enroll.confirm.for_good": "Once this is finished, there is a household, and that cannot be undone.",
  "enroll.confirm.which": "That is why Vilicus asks for your passkey again: take the one that begins with “Administration”. The new member’s comes right after it.",
  "enroll.confirm.back": "Change the name or the language",
  "enroll.confirmed": "Now the passkey of the new member",
  "enroll.confirmed.explanation": "You confirmed as the administrator. The passkey your browser makes next is a new one: it begins with “Member” and their name, and signs them in.",
  "enroll.make": "Create this member’s passkey",
  "enroll.leave": "Stop adding this member",
  "enroll.leave.explanation": "Nothing is stored before the last step. If you stop, start again the way you began, from the administration or with a new token from the server, and delete the new passkey from your device.",
  "enroll_host.title": "Join the household",
  "enroll_host.explanation":
    "This page is for the person who joins the household, with a token from the server. If that is not you, close it.",
  "enroll_host.command": "sudo vilicus member add",
  "enroll_host.step.code": "There, an adult of the household types their own passphrase. Is there no member yet? Then the command is “sudo vilicus member enroll-first”, and the admin recovery code is typed there. Neither the passphrase nor the code is ever typed on this page.",
  "enroll_host.step.token": "The server then shows an enrollment token. Type that token here.",
  "enroll_host.token": "Enrollment token",
  "enroll_host.token.mistyped":
    "This is not an enrollment token: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "enroll_host.token.refused":
    "This is not a token Vilicus is waiting for. The command on the server gives you one.",
  "enroll_host.token.expired":
    "This token no longer works. Start the command on the server again: it gives you a new one.",
  "enroll_host.token.used":
    "This token was already used, and each works only once. End the command on the server and start it again: it gives you a new one. If somebody else used this one, that also shuts them out.",
  "enroll_host.taken":
    "A member signs in with this browser, and a browser is for one of them. Use another browser or your own device: the token still works.",
  "enroll_host.ended":
    "This browser can no longer make the passkey: the time is over, its last answer was lost, or it was ended on the server. If you made a passkey that begins with “Member”, delete it. The command on the server gives you a new token.",
  "enroll_host.other_name":
    "The server has named somebody else since then. The name above is the one that counts now. If it is yours, press the button again. If not, close this page.",
  "enroll_host.not_due":
    "Vilicus is not waiting for a new member now. On the server, “sudo vilicus status” says how things stand.",
  "enroll_host.passkey": "Create your passkey, {name:text}",
  "enroll_host.passkey.self":
    "This account becomes yours alone. If the name above is not yours, close this page. Whoever sits at the server gives you the token, and does nothing here for you.",
  "enroll_host.passkey.browser": "Use the browser you will open Vilicus with, and no private window.",
  "enroll_host.passkey.unsettled":
    "Somebody already began to join in this browser, and Vilicus has not said here that it ended well. If that was not you and they are a member now, stop here and use another browser or your own device: your passkey would take the place of what signs them in here.",
  "enroll_host.time_over":
    "The time should be over. If this was not finished in another tab, whoever adds you starts again on the server.",
  "enroll_host.make": "Create my passkey",
  "reenroll.title": "Get back in with your passphrase",
  "reenroll.explanation": "This page is for a member of the household who has lost every passkey and still knows their passphrase, with a token from the server. If that is not you, close it.",
  "reenroll.never_first": "This page asks for your passphrase too, but only after the token. If a page asks for it first, close that page.",
  "reenroll.paired_already": "A member signs in with this browser already. If that is you, go on here. If it is somebody else, use another browser or your own device.",
  "reenroll.command": "sudo vilicus member reenroll",
  "reenroll.step.passphrase": "There, type your name and, when it is asked for, your passphrase. Nobody else’s works for you.",
  "reenroll.step.token": "The server then shows a token. Type that token here.",
  "reenroll.token": "Token",
  "reenroll.token.mistyped": "This is not such a token: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "reenroll.token.refused": "This is not a token Vilicus is waiting for. On the server, “sudo vilicus member reenroll” gives you one.",
  "reenroll.token.expired": "This token no longer works. On the server, “sudo vilicus member reenroll” gives you a new one.",
  "reenroll.token.used": "This token was already used, and each works only once. On the server, “sudo vilicus member reenroll” gives you a new one. If somebody else used this one, that also shuts them out.",
  "reenroll.ended": "This does not go on here: the time is over, your passphrase was changed, or it was ended at the server. Nothing of your account was changed here. If you made a new passkey, delete it from your device. “sudo vilicus member reenroll” on the server gives you a new token.",
  "reenroll.time_over": "The time should be over. If this was not finished in another tab, start again on the server.",
  "reenroll.passphrase": "Your passphrase, {name:text}",
  "reenroll.passphrase.explanation": "If the name above is not yours, close this page. Your passphrase shows that it is you who has the token. It unlocks nothing here.",
  "reenroll.passphrase.wrong": "This is not your passphrase. Look at what you type. The next try has to wait: a second at first, and longer each time. After a few wrong ones you start again on the server.",
  "reenroll.passphrase.tries_used": "The passphrase was wrong too often. Nothing of your account was changed. “sudo vilicus member reenroll” on the server gives you a new token.",
  "reenroll.passkey": "Create your new passkey, {name:text}",
  "reenroll.passkey.again": "This browser no longer has the key that goes with the passkey you made. Create another one. Once all is done, delete the one you do not need from your device.",
  "reenroll.passkey.elsewhere": "Your former passkeys and browsers work as before until the last step. There you choose which of them stay.",
  "reenroll.passkey.browser": "Use the browser you will open Vilicus with, and no private window.",
  "reenroll.passkey.make": "Create my new passkey",
  "reenroll.passkey.held": "The device you chose has a passkey of yours that Vilicus knows. If you can still use that one, you need no new one: stop here, and pair this browser with “sudo vilicus device pair” on the server. If not, choose another device or a security key.",
  "reenroll.passkey.other_member": "Another member signs in with this browser, and a browser is for one of them. No passkey was made. Use another browser or your own device: “sudo vilicus member reenroll” on the server gives you a new token.",
  "reenroll.destination": "Where your alerts go",
  "reenroll.destination.explanation": "Vilicus alerts you there when no page is open, also of what you do here. So it makes sure first that a test reaches you.",
  "reenroll.there.nothing": "The phone may be lost, or its push server may be away. Go back to try again, or to choose another place. Without one that reaches you, you cannot finish here.",
  "reenroll.keep": "What stays of what you had",
  "reenroll.keep.explanation": "Tick only what you still have and trust. Everything that you do not tick stops working as you finish.",
  "reenroll.keep.this": "This browser was paired with you before. It gets a new key, and its former one stops working.",
  "reenroll.keep.nothing": "There is nothing left of what you had.",
  "reenroll.keep.sessions": "You are signed out everywhere, also where you keep the passkey or the browser, and your data is locked. Every adult of the household is told.",
  "reenroll.keep.changed": "What you had has changed meanwhile. Look at the list again, and choose once more.",
  "reenroll.trying": "One moment: Vilicus stores this.",
  "reenroll.finish": "Finish",
  "reenroll.done": "Your new passkey is stored",
  "reenroll.done.explanation": "Now look at the server: it has one step left, and nobody signs in here before it says so. Then sign in with your new passkey.",
  "reenroll.done.former": "If your device still offers a passkey that you did not keep, delete it there.",
  "reenroll.done.sign_in": "Go to the sign-in",
  "reenroll.done.not_kept": "The passkey is good, but this browser did not keep its key. At the server, go on and type “no” when it asks whether you are signed in. Then allow this site to store data, and pair this browser there with “sudo vilicus device pair”.",
  "pair.title": "Pair this browser",
  "pair.explanation":
    "This page is for a member of the household who wants to use Vilicus in this browser too. Somebody has to be at the server for it. If that is not you, close this page.",
  "pair.never_here": "Never type your passphrase on this page. You type it at the server only. This page asks for the code that the server then shows.",
  "pair.keeps":
    "Use the browser you want to keep, and no private window: a private window forgets its key as you close it.",
  "pair.paired_already":
    "This browser is paired with a member already. Whoever that is can no longer sign in here if you pair it with somebody else. Two members who share a computer each use a browser profile of their own.",
  "pair.passkey": "Your passkey first",
  "pair.passkey.needed": "A paired browser lets nobody in without a passkey. Make sure that you can use yours here:",
  "pair.passkey.synchronised":
    "If your passkeys follow you through an account or a password manager, sign in to it on this device first. If that is not possible here, use the phone that has your passkey.",
  "pair.passkey.phone":
    "If your passkey is on a phone, have that phone with you, also when this is a new phone, and turn Bluetooth on for both. When the browser asks for the passkey, choose to use another phone, and scan the code it shows. If this browser does not offer that, use another browser.",
  "pair.passkey.security_key": "If it is on a security key, have the key with you: you plug it in here, or hold it to the phone.",
  "pair.passkey.elsewhere":
    "If your only passkey is on another computer and stays there, you cannot sign in here. Stop now. Open Vilicus on that computer first, and add another passkey under “Your account”, on your phone or on a security key.",
  "pair.steps": "Then at the server",
  "pair.command": "sudo vilicus device pair",
  "pair.step.passphrase": "There, type your name and, when it is asked for, your passphrase. Nobody else’s works for you.",
  "pair.step.code": "The server then shows a pairing code for {minutes:number} minutes. Type that code here.",
  "pair.code": "Pairing code",
  "pair.code.hint": "Only the server gives this code. Vilicus sends none in a message, and nobody calls you with one.",
  "pair.code.mistyped": "This is not a pairing code. Compare it with the one the server shows.",
  "pair.code.refused":
    "Vilicus does not accept this code: it is over, was used, or a digit is wrong. After a few wrong ones the right one is over too. “sudo vilicus device pair” gives a new one.",
  "pair.too_many_tries":
    "Too many tries came from the address of this device. Wait half a minute, then try again, with a new code if this one is over.",
  "pair.in_doubt": "Vilicus did not answer. Try once more with the same code.",
  "pair.give": "Go on",
  "pair.trying": "Making the key of this browser.",
  "pair.number": "Type this number at the server",
  "pair.number.words": "{number:text}",
  "pair.number.refused":
    "If the server refuses this number, type “stop” there and begin again with a new code: the last four digits may have been mistyped here. If it refuses the number of a code you typed right, or did not ask for one, do not go on. Somebody may be between this browser and Vilicus.",
  "pair.number.waiting": "Keep this page open. It goes on by itself once the number is typed. Then look at the server: it has one step left.",
  "pair.over":
    "This browser was not paired: the time was over, the command was stopped, or the number was not the right one. Start again at the server.",
  "pair.not_kept":
    "Vilicus paired this browser, but the browser did not keep its key, so it is good for nothing. At the server, go on and type “no” when it asks whether you are signed in: that takes this browser back. Allow this site to store data, then start again.",
  "enroll.time_left": {
    by: "minutes",
    cases: {
      one: "There is {minutes:number} minute left for all the steps.",
      other: "There are {minutes:number} minutes left for all the steps.",
    },
  },
  "enroll.time_over": "The time should be over. Reload this page: it says how things stand.",
  "enroll.too_late": "The time ran out, and nothing was stored. Whoever adds you starts again on the server.",
  "enroll.elsewhere": "This enrollment does not go on here. Reload this page: it says how things stand.",
  "enroll.in_doubt": "Vilicus did not answer. Reload this page: it says how to go on.",
  "enroll.passphrase": "Choose your passphrase",
  "enroll.passphrase.explanation": "It unlocks your data. Your passkey signs you in, and the passphrase opens what is yours: you need both.",
  "enroll.passphrase.method": "Let chance choose: open a dictionary five times without looking and take a word each time. What you think up yourself is easier to guess than it seems.",
  "enroll.passphrase.own": "Take one that you use nowhere else.",
  "enroll.passphrase.browser": "If the browser offers to remember it, say no: it would lie beside your passkey.",
  "enroll.passphrase.nobody": "Nobody can give it back to you, not even whoever administers Vilicus.",
  "enroll.passphrase.field": "Passphrase",
  "enroll.passphrase.again": "The same again",
  "enroll.passphrase.differ": "The two are not the same. Look at what you typed.",
  "enroll.passphrase.see": "Show what I type",
  "enroll.passphrase.hide": "Hide what I type",
  "enroll.passphrase.give": "Use this passphrase",
  "enroll.secret": "Write down your recovery secret",
  "enroll.secret.explanation": "It opens your data if you forget your passphrase. If you lose both, your data is lost for good.",
  "enroll.papers.new": "This paper",
  "enroll.papers.new.head": "At the top, write:",
  "enroll.papers.new.title": "Vilicus - recovery - {name:text}",
  "enroll.papers.new.opens": "It is yours alone. Whoever has it can open your data and, once you are let in, that of the household: show it to nobody, not even to whoever administers Vilicus.",
  "enroll.papers.new.place": "Keep it at home, where you keep your own papers, and never with the backup secret.",
  "enroll.papers.before": "The papers from the setup",
  "enroll.papers.before.explanation": "If you set Vilicus up, you have two others. Look at the first letter of the code, and write at the top what is missing:",
  "enroll.papers.backup.title": "Vilicus - backups",
  "enroll.papers.backup": "begins with K. It opens the backups if the server is lost. It belongs outside your home.",
  "enroll.papers.admin.title": "Vilicus - administration",
  "enroll.papers.admin": "begins with A. It gives the administration back, and opens nobody’s data. Keep it at home, but not beside the server.",
  "enroll.secret.show": "Show my recovery secret",
  "enroll.secret.once": "Write all of it down by hand. Do not take a photo, do not print it and do not save it on this device. If you leave this page now, Vilicus makes another secret, and this one is good for nothing.",
  "enroll.secret.type": "Type these groups from the paper that begins with R",
  "enroll.secret.in_doubt": "Vilicus did not answer. Reload this page. If it offers to show a recovery secret again, the one on your paper is good for nothing: start again with a new one.",
  "enroll.destination": "Choose where Vilicus alerts you",
  "enroll.destination.explanation": "This is the last step. Vilicus alerts you there as a member, for example when somebody adds a passkey to your account. It stays apart from the alerts of the administration.",
  "alerts.server.offered": "The server that the administration uses",
  "alerts.server.offered.explanation": "It is {host:text}. You subscribe to a topic of your own there.",
  "alerts.home.by_administrator": "Vilicus reaches only servers that the administration has named. If yours is not among them, take another one.",
  "session.signed_out": "You are not signed in",
  "session.signed_out.explanation": "Sign in with the passkey you have for Vilicus.",
  "session.signed_in": "You are signed in",
  "session.signed_in.explanation": "This version of Vilicus has nothing more to show yet.",
  "session.proof_every": {
    by: "minutes",
    cases: {
      one: "Vilicus asks for your passkey again every {minutes:number} minute.",
      other: "Vilicus asks for your passkey again every {minutes:number} minutes.",
    },
  },
  "session.proof_every.hours": {
    by: "hours",
    cases: {
      one: "Vilicus asks for your passkey again every {hours:number} hour.",
      other: "Vilicus asks for your passkey again every {hours:number} hours.",
    },
  },
  "session.unproven": "Is it still you?",
  "session.unproven.explanation":
    "Vilicus asks for your passkey again from time to time, so that nobody else goes on in your place.",
  "session.lost": "You have to sign in again",
  "device.not_paired": "Vilicus does not know this browser",
  "device.not_paired.explanation":
    "Vilicus opens only in a browser that is paired with it. If you have paired one, use it in its usual window, not a private one. If its data was cleared, it has to be paired again. That is done at the server, with the command “sudo vilicus device pair” and the passphrase of the member. Nothing else gives a pairing code.",
  "device.no_storage": "This browser keeps nothing for Vilicus",
  "device.no_storage.explanation":
    "Vilicus needs to keep a key in this browser. Allow this site to store data in the settings of the browser, then reload the page.",
  "device.busy": "Vilicus is waiting for another tab",
  "device.busy.explanation":
    "Another tab of Vilicus in this browser is still waiting for an answer. Close the tabs you do not need, then try again.",
  "device.other_session": "Another tab went on",
  "device.other_session.explanation": "Vilicus was used in another tab of this browser meanwhile. Nothing was changed from here. Go on in that tab, or reload this page.",
  "device.too_old": "This browser is too old for Vilicus",
  "device.too_old.explanation": "Update this browser, or use another one that is paired with Vilicus.",
  "sign_in.failed": "Signing in did not work",
  "passkey.asking": "Follow what your device asks.",
  "passkey.not_given":
    "Your device gave no passkey. You cancelled, it took too long, or this device has no passkey for Vilicus.",
  "passkey.other_address":
    "Passkeys do not work at this address. Use the one you got from the person who installed Vilicus.",
  "passkey.none": "This browser does not support passkeys. Use an up-to-date browser.",
  "confirm.waiting": "Confirm with your passkey",
  "confirm.waiting.explanation": "Nothing is done until you confirm.",
  "confirm.unreadable": "Vilicus cannot show this action",
  "confirm.unreadable.explanation":
    "This page cannot tell what there is to confirm, so nothing was done. Reload the page and start again.",
  "confirm.done": "Done",
  "confirm.done.explanation": "You confirmed, and Vilicus did it.",
  "confirm.not_done": "This was not done",
  "confirm.in_doubt": "Check whether this was done",
  "action.sign_in": "Sign in with a passkey",
  "action.sign_out": "Sign out",
  "action.prove": "Continue with a passkey",
  "action.confirm": "Confirm with a passkey",
  "action.show_again": "Show again",
  "action.next": "Show the next action",
  "members.title": "Members of the household",
  "members.explanation": "You see who is in the household and how each account stands. The administration has no key to their data.",
  "members.none": "There is no member yet.",
  "members.unlocked": "Data unlocked",
  "members.locked": "Data locked",
  "members.active": "Account active",
  "members.waiting": "Added, and not admitted to the household yet",
  "members.suspended": "Account suspended: nobody can sign in with it",
  "devices.title": "Your browsers and devices",
  "devices.explanation": "You can use Vilicus on each of these. Remove one that you do not know, no longer have, or give away.",
  "devices.this": "The browser you are using",
  "devices.paired": "Paired on {when:instant}.",
  "devices.signed_in_at": "Last sign-in on {when:instant}.",
  "devices.unused": "Nobody has signed in on it since it was paired.",
  "devices.signed_in": "Somebody is signed in on it now.",
  "devices.remove": "Remove",
  "devices.confirm": "Remove this one?",
  "devices.confirm.this":
    "It is the browser you are using. You are signed out at once, and it no longer opens Vilicus. Every adult of the household is told.",
  "devices.confirm.other":
    "Any session on it ends at once, and it no longer opens Vilicus. Every adult of the household is told.",
  "devices.confirm.again":
    "To use Vilicus on it again, you have to pair it at the server, with the command “sudo vilicus device pair” and your passphrase.",
  "devices.confirm.last":
    "It is the only one you have. After that you cannot sign in anywhere, until you pair a browser at the server, with the command “sudo vilicus device pair” and your passphrase.",
  "devices.confirm.stays": "Your passkeys are not removed with it. What is unlocked stays so until its time is over, or until you lock it. Tasks that an assistant is doing for you stop.",
  "devices.confirm.remove": "Remove it",
  "devices.confirm.keep": "Keep it",
  "devices.removed": "It is removed.",
  "devices.gone": "It was removed already.",
  "devices.in_doubt": "Vilicus did not answer. What is no longer in the list is removed.",
  "private.title": "Servers on the household network",
  "private.explanation":
    "Vilicus reaches nothing on your own network, except the servers you name here. You need this if your notifications go to a server at home.",
  "private.none": "You have named none yet.",
  "private.since": "Named on {when:instant}.",
  "private.host": "Name of the server",
  "private.host.hint": "A name such as push.home.arpa, not an address. Vilicus asks your network where it is.",
  "private.port": "Port",
  "private.port.hint": "443 for most servers. The address of the server says if it is another one.",
  "private.port.is": "Port {port:text}",
  "private.range": "Range of addresses",
  "private.range.hint":
    "The address of the server and /32, such as 192.168.1.20/32. If that address changes now and then, the smallest range it stays in, such as 192.168.1.0/24. If the name leads anywhere else, Vilicus does not connect.",
  "private.name_it": "Name this server",
  "private.remove": "Remove this server",
  "private.back": "Back to the list",
  "private.confirm.name":
    "Vilicus will be able to reach this server, at an address of this range and on this port alone. The assistant and the plugins will not.",
  "private.confirm.remove":
    "Vilicus will no longer reach this server. The notifications that go there no longer arrive, except for those who have a second destination.",
  "private.confirm.replaces":
    "This server is in your list already. The new range takes the place of the one it has now, for everybody whose notifications go there:",
  "private.confirm.told":
    "Every adult of the household is told. As long as there is none, only you are, and the first ones learn of it when they join. The audit log keeps it.",
  "stop.open": "Stop all assistants",
  "stop.question": "Stop all assistants and plugins?",
  "stop.what": "They stop at once, for the whole household. What anybody unlocked is locked, and has to be unlocked again. Every adult is told that it was you.",
  "stop.back": "An adult can have them act again, with their passkey. What they were doing is not taken up again. What they already sent or changed stays as it is.",
  "stop.now": "Stop them now",
  "stop.keep": "Do not stop them",
  "stop.title": "All assistants and plugins are stopped",
  "stop.done": "Nothing acts for the household by itself any more, until an adult allows it again. What was unlocked is locked.",
  "stop.asking": "Vilicus is being asked to stop them. It is not done before this page says so.",
  "stop.in_doubt": "Vilicus did not say that it is done. The assistants may still be running: try again. That does no harm, even if they are stopped by now.",
  "stop.at_server": "If that does not help, this command stops them at the server:",
  "stop.command": "sudo vilicus killswitch",
  "stopped.explanation": "Nothing acts for the household by itself, until an adult allows it again.",
  "stopped.since": "They were stopped on {when:instant}.",
  "stopped.people": "You can go on using Vilicus yourself.",
  "stopped.not_kept": "The server does not say that it stored it. If it did not, nobody was told, and the assistants may act again once Vilicus is started again. Try once more, it does no harm:",
  "stopped.again": "Stop them once more",
  "stopped.before": "Before you allow it again, find out why they were stopped.",
  "stopped.who": "The alert says who did it.",
  "stopped.resume": "Let them act again",
  "stopped.not_yours": "An adult of the household can have them act again, on their own device.",
  "stopped.not_yours.admin": "You cannot have them act again, neither here nor at the server. An adult of the household does it on their own device.",
  "stopped.confirm": "If you confirm, the assistants and the plugins of the whole household may act again.",
  "stopped.confirm.anew": "What they were doing will not be taken up again. Each begins anew when it is next needed.",
  "stopped.confirm.told": "Every adult will be told that it was you. The audit log keeps it.",
  "stopped.resumed": "The assistants and the plugins may act again. Every adult is told that it was you.",
  "stopped.still": "All assistants and plugins are still stopped.",
  "stopped.in_doubt": "Go back: this page then says whether they are stopped.",
  "clock.title": "The clock of the server has to be checked",
  "clock.cause.clock_jump": "The clock of the server jumped. It may have been set, by itself or by hand.",
  "clock.cause.clock_jump.ahead":
    "The clock of the server jumped ahead. The server may have slept in between, or its clock may have been set, by itself or by hand.",
  "clock.cause.clock_behind": "When Vilicus started, the clock of the server was behind the time it had last seen.",
  "clock.cause.delay_disagreement": "The clock of the server and the time that Vilicus counted do not agree.",
  "clock.before": "Before, it showed {when:instant}.",
  "clock.before.last": "Before, Vilicus last saw it show {when:instant}.",
  "clock.after": "Then it showed {when:instant}.",
  "clock.restored": "It has been put back since, within a minute.",
  "clock.not_measured": "How far it moved is not known: Vilicus did not run all of that time.",
  "clock.minutes": {
    by: "minutes",
    cases: {
      one: "That is about {minutes:number} minute.",
      other: "That is about {minutes:number} minutes.",
    },
  },
  "clock.hours": {
    by: "hours",
    cases: {
      one: "That is about {hours:number} hour.",
      other: "That is about {hours:number} hours.",
    },
  },
  "clock.days": {
    by: "days",
    cases: {
      one: "That is about {days:number} day.",
      other: "That is about {days:number} days.",
    },
  },
  "clock.held": "Until an adult has looked at it, these do not go on:",
  "clock.held.none": "No delay waits for it now. One that begins would not end until an adult has looked at the clock.",
  "clock.held.adult_veto": "The time in which the adults can refuse another adult",
  "clock.held.recovery_wait": "The wait before an account is recovered",
  "clock.held.other": "Another delay that protects the household",
  "clock.own": "One of them is for something that you asked for. Every adult will be told that it was you who checked the clock.",
  "clock.now": "The server now has {when:instant}.",
  "clock.here": "This device has {when:instant}.",
  "clock.differ": "The two are more than a minute apart, so one of them is wrong. Do not confirm before you know which.",
  "clock.compare":
    "Compare the time of the server with a watch or a phone that is right. If it is wrong, have the person who looks after the server set it first.",
  "clock.check": "The time of the server is right",
  "clock.not_yours":
    "You cannot confirm this yourself. Show it to another adult, or to the person who looks after the server.",
  "clock.not_yours.admin":
    "You cannot confirm this here. Ask an adult of the household to do it on their own device. Or do it at the server, once its clock is right, with this command:",
  "clock.command": "sudo vilicus clock acknowledge",
  "clock.confirm": "When you were asked, the clock of the server showed {when:instant}. You confirm that this was right.",
  "clock.confirm.goes_on":
    "The delays then go on. None becomes shorter: each still takes all of its time. If the clock is put right later, you will be asked again.",
  "clock.confirm.own": "One of these delays is for something that you asked for. Every adult is told so.",
  "clock.confirm.told": "Every adult is told that it was you. The audit log keeps it.",
  "additions.title": "Adults who were added",
  "additions.explanation":
    "An adult who is added gets what the household shares after at least a day, once another adult unlocks. Until then, any adult can refuse them.",
  "additions.none": "Nobody waits.",
  "additions.notice": "Somebody was added as an adult and waits",
  "additions.notice.look": "Look at it, and refuse this person if needed",
  "additions.yours": "You were added to this household, and do not have what it shares yet",
  "additions.by": "Answers for them",
  "additions.by_you":
    "You answer for them: they were added at the server with your passphrase, or you took them over. If that was not you, take it back now and change your passphrase.",
  "additions.since": "Enrolled on {when:instant}.",
  "additions.delay": "They can be refused at least until {until:instant}.",
  "additions.unreached":
    "The notifications of an adult do not arrive, so there is more time to refuse: until they do, and as a rule no longer than {until:instant}.",
  "additions.adult_suspended":
    "An adult is suspended and cannot refuse them, so there is more time: as a rule until {until:instant}, or until that suspension ends.",
  "additions.delay.yours":
    "An adult can refuse you for a while, as a rule until {until:instant} at the latest. After that you get it once another adult unlocks.",
  "additions.suspended": "They are suspended, and get nothing. If they are not to come back, refuse them: that ends it for good.",
  "additions.orphaned": "Since a suspension no adult answers for them. They get nothing until one takes this over.",
  "additions.orphaned.yours": "No adult answers for you at the moment. Ask one to take your addition over in Vilicus.",
  "additions.unchecked":
    "The time is over, but nobody confirmed at the server that this is the person who was named. They get nothing before that.",
  "additions.unchecked.yours":
    "The time is over, but nobody confirmed at the server that it is you. Ask the person who added you.",
  "additions.not_checked": "Nobody confirmed at the server yet that this is the person who was named.",
  "additions.due": "The time is over: they get what the household shares as soon as an adult unlocks, but not while everything is stopped. Until then they can still be refused.",
  "additions.due.yours":
    "The time is over: you get what the household shares once another adult unlocks, but not while everything is stopped. If your data is unlocked then, lock it and unlock it again.",
  "additions.refuse": "Refuse this person",
  "additions.take_back": "Take back this addition",
  "additions.confirm": "You refuse this person, who was added to the household:",
  "additions.confirm.own": "You take back the addition of this person:",
  "additions.take_over": "Take this over",
  "additions.confirm.over": "You answer for this person from now on:",
  "additions.confirm.over.next":
    "Every adult has another 24 hours at least to refuse them. After that they get what the household shares, once somebody confirmed at the server who they are and an adult unlocks. Only confirm if you know who they are.",
  "additions.confirm.lost":
    "They are signed out at once and cannot sign in any more. What they stored since they enrolled is lost for good. They never had anything of the household.",
  "additions.confirm.keys": "Their keys are deleted from the server the next time an adult unlocks.",
  "additions.confirm.told": "Every adult is told that it was you. The audit log keeps it.",
  "additions.refused.done": "They are signed out and cannot sign in any more. They get nothing of the household.",
  "additions.refused.not_done":
    "They were not refused. Go back and look whether they still wait. If they do not and nobody else refused them, they have what the household shares now: have them suspended at the server with “sudo vilicus member suspend”.",
  "additions.refused.in_doubt":
    "Nobody can say yet whether they were refused. Go back and look whether they still wait. If they do not, and no alert says that they were refused, they have what the household shares now: have them suspended at the server with “sudo vilicus member suspend”.",
  "additions.taken_over.done": "You answer for them now, and the time to refuse them has begun again.",
  "additions.taken_over.not_done": "You did not take them over. Go back and look how it stands now.",
  "additions.taken_over.in_doubt": "Nobody can say yet whether it was done. Go back and look whether they still wait, and how.",
  "audit.title": "What the audit log says about you",
  "audit.explanation": "Vilicus writes down what is done with it, whether it was done or refused. Here you see what you did, what was done for you or in your name, and what concerns the whole instance. What concerns another member is not shown, nor what others did in the data of the household, nor what Vilicus cannot tie to anybody.",
  "audit.locked": "This is part of your data, which is locked. Unlock it on the home page, then come back.",
  "audit.reading": "Vilicus is reading the audit log.",
  "audit.none": "There is nothing about you in the audit log.",
  "audit.none_yet": "Nothing about you in the part that Vilicus has read. There is an older part.",
  "audit.earlier": "Show what came before",
  "audit.latest": "Read the end of the log again",
  "audit.at": "On {when:instant}",
  "audit.by": "By: {who:text}",
  "audit.by.you": "You",
  "audit.by.at_host": "Somebody at the server, with a passphrase typed as yours",
  "audit.by.itself": "Vilicus itself",
  "audit.by.administrator": "The administrator, at the time",
  "audit.by.somebody_else": "Somebody else with an account",
  "audit.tier.0": "It only reads.",
  "audit.tier.1": "It can be undone.",
  "audit.tier.2": "It cannot be undone, or it reaches somebody outside.",
  "audit.tier.H": "Only a person can do it, never an assistant.",
  "audit.done": "Done",
  "audit.refused": "Refused. Nothing was done. Reason:",
  "audit.failed": "It failed. Reason:",
  "audit.unknown": "Vilicus does not know whether it was done.",
  "audit.action.unknown": "An action with this name:",
  "audit.range": "In this range of addresses:",
  "audit.parameters": "Fingerprint of the details",
  "audit.parameters.explanation": "The log does not say what was typed or chosen. It keeps this fingerprint, which cannot be turned back into the details without a key that only Vilicus has.",
  "audit.head.title": "The fingerprint of the whole log",
  "audit.head.explanation": "Each entry of the log is tied to the one before, and this fingerprint stands for all of them, up to the last. It changes with every new entry, also with those that you are not shown. So noting it down is of no use: a later one is different, and comparing the two proves nothing.",
  "audit.head.information": "It is here for information only. You have nothing to do with it, and this page does not check the log: Vilicus does that by itself, regularly.",
  "audit.sink.title": "A copy elsewhere",
  "audit.sink.absent": "No other server keeps a copy of the end of the log. If somebody who controls this server wrote the log again, it might not be noticed.",
  "audit.sink.not_yet": "Another server is to keep a copy of the end of the log. It has kept nothing yet.",
  "audit.sink.takes": "Another server keeps a copy of the end of the log. It last did so on {when:instant}.",
  "audit.sink.takes_nothing": "Another server is to keep a copy of the end of the log, but it has kept nothing since {when:instant}. The administrator can look at it.",
  "audit.by.Member": "Somebody Vilicus does not know",
  "audit.by.Cli": "A command on the server",
  "audit.by.AiTask": "An assistant",
  "audit.by.Plugin": "A plugin",
  "audit.by.Event": "Vilicus itself",
  "audit.by.Rule": "A rule of the house",
  "audit.by.Display": "A screen of the household",
  "audit.by.Adapter": "A link to a device",
  "audit.by.Playbook": "A prepared procedure",
  "audit.did.member.unlock": "Unlock the data of a member",
  "audit.did.member.unlock_from_host": "Unlock the data of a member at the server",
  "audit.did.member.extend_unlock": "Change until when the data stays unlocked",
  "audit.did.member.extend_unlock_from_host": "Change at the server until when the data stays unlocked",
  "audit.did.member.unlock_at_host": "Ask at the server to unlock the data of a member",
  "audit.did.member.find": "Look for a member by name",
  "audit.did.member.list": "List the members",
  "audit.did.member.may_add_adult": "Ask whether an adult can be added",
  "audit.did.member.add_adult": "Begin to add an adult",
  "audit.did.member.authorize_addition": "Allow an adult to be added",
  "audit.did.member.cancel_addition": "Stop adding an adult",
  "audit.did.member.refuse_addition": "Refuse an adult who was added",
  "audit.did.member.take_over_addition": "Take over the addition of an adult",
  "audit.did.member.admitted": "Get what the household shares",
  "audit.did.member.may_refuse_adult": "Ask who can be refused",
  "audit.did.member.refuse_adult": "Begin to refuse an adult",
  "audit.did.member.authorize_refusal": "Allow an adult to be refused",
  "audit.did.member.sign_added_out": "Sign out the adult who was added",
  "audit.did.member.added_signed_in": "Check that the adult who was added has signed in",
  "audit.did.member.lock": "Lock the data of a member",
  "audit.did.member.suspend": "Suspend a member",
  "audit.did.member.unlock_ended": "Lock the data again, as the time was over or Vilicus had to",
  "audit.did.member.recover": "Get back in with the recovery secret",
  "audit.did.member.login": "Sign in",
  "audit.did.member.logout": "Sign out",
  "audit.did.member.step_up": "Confirm an action with a passkey",
  "audit.did.member.add_passkey": "Add a passkey",
  "audit.did.member.remove_passkey": "Remove a passkey",
  "audit.did.member.change_passphrase": "Change the passphrase",
  "audit.did.member.destination": "Set where a member is alerted",
  "audit.did.member.change_destination": "Ask to change where a member is alerted",
  "audit.did.member.use_session": "Use a session",
  "audit.did.member.prove_session": "Show with a passkey who is there",
  "audit.did.member.enroll": "Add a member",
  "audit.did.member.enroll_from_host": "Add the first member from the server",
  "audit.did.member.may_enroll_first": "Ask whether the first member can be added",
  "audit.did.member.enroll_first": "Have the first member added",
  "audit.did.member.sign_first_out": "Sign the first member out",
  "audit.did.member.first_signed_in": "Ask whether the first member has signed in",
  "audit.did.member.open_enrollment": "Begin to add a member",
  "audit.did.member.add_device": "Add a browser or a device",
  "audit.did.member.open_pairing": "Bring a pairing code in a browser",
  "audit.did.member.add_device_from_host": "Pair a browser from the server",
  "audit.did.member.remove_device": "Remove a browser or a device",
  "audit.did.member.authorize_reenrollment": "Ask at the server for a token to get back in",
  "audit.did.member.open_reenrollment": "Bring the token to get back in",
  "audit.did.member.reenroll": "Get back in with a new passkey",
  "audit.did.member.begin_reenrollment": "Give a token to a member who lost every passkey",
  "audit.did.member.reenrollment": "Look how far a member is who gets back in",
  "audit.did.member.end_reenrollment": "End the return of a member",
  "audit.did.device.pair": "Ask at the server for a code to pair a browser",
  "audit.did.device.confirm_pairing": "Pair the browser that brought the code",
  "audit.did.device.end_pairing": "End the pairing of a browser",
  "audit.did.device.to_check": "Look for a paired browser that is not checked yet",
  "audit.did.device.sign_paired_out": "Sign out the browser that was paired",
  "audit.did.device.paired_signed_in": "Check that the member has signed in on the paired browser",
  "audit.did.device.remove_paired": "Remove the browser that was paired",
  "audit.did.bootstrap.open": "Open the setup with the setup code",
  "audit.did.bootstrap.name": "Choose a name for the instance",
  "audit.did.bootstrap.token": "Make a setup code",
  "audit.did.bootstrap.restart": "Start the setup again",
  "audit.did.bootstrap.finish": "Finish the setup at the server",
  "audit.did.administrator.create": "Make the administrator",
  "audit.did.administrator.open_recovery": "Open the way back of the administrator",
  "audit.did.administrator.recover": "Ask for the way back of the administrator",
  "audit.did.administrator.recovered": "The administrator came back",
  "audit.did.administrator.check_passkey": "Check the passkey of the administrator",
  "audit.did.administrator.code": "Show the recovery code of the administrator",
  "audit.did.administrator.code_kept": "Check that the recovery code was copied",
  "audit.did.administrator.pass_over_check": "Go on although the passkey could not be checked",
  "audit.did.administrator.check_refused": "Say that the passkey is not that of the administrator",
  "audit.did.administrator.signed_in": "Ask whether the administrator has signed in",
  "audit.did.administrator.pass_over_sign_in": "Go on although the administrator could not sign in",
  "audit.did.administrator.destination": "Set where the administrator is alerted",
  "audit.did.administrator.change_destination": "Change where the administrator is alerted",
  "audit.did.administrator.replace_code": "Replace the recovery code of the administrator",
  "audit.did.administrator.enroll_member": "Allow a new member",
  "audit.did.backup.secret": "Make the backup secret",
  "audit.did.instance.create": "Create the instance",
  "audit.did.instance.name": "Give the instance its name",
  "audit.did.instance.status": "Ask how Vilicus is doing",
  "audit.did.instance.set_audit_sink": "Set the remote audit sink",
  "audit.did.instance.remove_audit_sink": "Remove the remote audit sink",
  "audit.did.instance.name_private_destination": "Name a server at home that Vilicus may reach",
  "audit.did.instance.remove_private_destination": "Remove a server at home from the list",
  "audit.did.instance.listen": "Change where Vilicus can be reached",
  "audit.did.host.acknowledge_swap": "Accept swap that is not encrypted",
  "audit.did.clock.acknowledge_jump": "Confirm the time of the server",
  "audit.did.clock.acknowledge": "Confirm the time from the server",
  "audit.did.kill_switch.trigger": "Stop all assistants and plugins",
  "audit.did.kill_switch.resume": "Let the assistants and plugins act again",
  "audit.did.clock.state": "Ask how the clock is doing",
  "audit.did.audit.verify": "Check the audit log",
  "audit.did.audit.loss": "Ask whether the audit log lost entries",
  "audit.did.audit.acknowledge": "Take note of a loss in the audit log",
  "audit.did.audit.open_sink_records": "Read the copy of the audit sink",
  "audit.did.audit.compare_sink": "Compare the audit log with the copy of the sink",
  "audit.did.notification.send": "A notification was held back, as there were too many",
  "audit.did.socket.connect": "Connect to the core of Vilicus",
  "audit.did.egress.connect": "Connect to a server outside",
  "audit.did.tool.list": "Ask which tools there are",
  "audit.did.tool.call": "Use a tool",
  "audit.did.tool.request": "Ask for something that Vilicus did not understand",
  "audit.did.plugin.state": "Use what a plugin keeps for itself",
  "audit.did.events.replay": "Give an event to a module again",
  "sink.title": "A copy of the end of the audit log",
  "sink.explanation":
    "Whoever has full control of this server could write another audit log. A server elsewhere, the remote audit sink, is sent the end of the log every quarter of an hour, so that such a change can be found afterwards. Set it on a machine that nobody can reach from this one.",
  "sink.learns":
    "Whoever runs it learns the address your connection comes from, when Vilicus runs and when it is backed up. Not what is in the log, nor when something happens.",
  "sink.key":
    "Only this Vilicus can read that copy, with its keys. Vilicus makes no backup yet: if you lose this server, the copy is worth nothing.",
  "sink.none": "There is none yet: a log that is written again by whoever controls this server would not be noticed.",
  "sink.now": "The sink there is now",
  "sink.since": "Set on {when:instant}.",
  "sink.taken": "It last said that it kept a record on {when:instant}.",
  "sink.taken.none": "It has kept no record yet.",
  "sink.failing": "It has kept nothing since {when:instant}. Vilicus goes on trying.",
  "sink.url": "Address of the sink",
  "sink.url.hint":
    "It begins with https:// and ends with a long path that is hard to guess. If the server is at home, name it first among the servers on the household network.",
  "sink.set": "Send it there",
  "sink.remove": "Remove this sink",
  "sink.back": "Back",
  "sink.confirm.set": "Vilicus will send the end of its audit log to this address, every quarter of an hour:",
  "sink.confirm.replaces": "If there is a sink already, it gets nothing more. Keep the copy it has.",
  "sink.confirm.remove":
    "Nothing is sent to this server any more. A change of the audit log by whoever controls the server of Vilicus can then not be found. Keep the copy it has:",
  "alerts.list.title": "Alerts",
  "alerts.list.explanation":
    "What Vilicus has to tell you, the latest first. You see it here whether your data is locked or not.",
  "alerts.list.seen_means":
    "Marking an alert as seen is for you alone. It changes nothing of what the alert is about, and settles nothing.",
  "alerts.list.none": "There is no alert for you.",
  "alerts.list.asking": "Waiting for your alerts.",
  "alerts.list.failed": "Your alerts could not be read. There may be some that you do not see here.",
  "alerts.list.old": "What is below may be out of date.",
  "alerts.mark": "Mark as seen",
  "alerts.mark_all": "Mark all shown here as seen",
  "alerts.seen": "Seen",
  "alerts.new": "New",
  "alerts.security": "About security",
  "alerts.raised": "On {when:instant}",
  "alerts.raised.first": "For the first time on {when:instant}",
  "alerts.over": "Over since {when:instant}",
  "alerts.times": {
    by: "times",
    cases: {
      one: "It happened {times:number} time.",
      other: "It happened {times:number} times.",
    },
  },
  "alerts.left_out": {
    by: "all",
    cases: {
      one: "{all:number} other alert that you have not seen does not fit here. Mark those you have read as seen, and it comes.",
      other: "{all:number} other alerts that you have not seen do not fit here. Mark those you have read as seen, and they come.",
    },
  },
  "alerts.left_out.security": {
    by: "security",
    cases: {
      one: "{security:number} of them is about security.",
      other: "{security:number} of them are about security.",
    },
  },
  "alerts.left_out.seen": {
    by: "seen",
    cases: {
      one: "{seen:number} older alert that you have seen is not shown.",
      other: "{seen:number} older alerts that you have seen are not shown.",
    },
  },
  "alerts.unseen": {
    by: "all",
    cases: {
      one: "{all:number} new alert",
      other: "{all:number} new alerts",
    },
  },
  "alerts.unseen.security": {
    by: "all",
    cases: {
      one: "{all:number} new alert, about security",
      other: "{all:number} new alerts, at least one about security",
    },
  },
  "alerts.unread": "Alerts, not read yet",
  "alerts.show_new": {
    by: "all",
    cases: {
      one: "Show {all:number} alert that came meanwhile",
      other: "Show {all:number} alerts that came meanwhile",
    },
  },
  "alerts.waiting":
    "You are not admitted to the household yet, so this page shows only what is about you. A notification can come for something else, which is not for you to see.",
  "alerts.own": "Your account now",
  "alerts.own.explanation": "If there is more here than you know of, somebody else may have a way into your account.",
  "alerts.passkeys": {
    by: "count",
    cases: {
      one: "{count:number} passkey",
      other: "{count:number} passkeys",
    },
  },
  "alerts.devices": {
    by: "count",
    cases: {
      one: "{count:number} paired browser",
      other: "{count:number} paired browsers",
    },
  },
  "alerts.unknown": "Vilicus has an alert that this page does not know",
  "alerts.unknown.do": "The page is older than the server. Load it again to read the alert.",
  "alert.field.member": "Member",
  "alert.field.by": "Who did it",
  "alert.field.in_name_of": "By somebody at the server, with a passphrase typed as that of",
  "alert.field.kept_passkeys": "Passkeys they keep, which open nothing now: {count:number}",
  "alert.field.unpaired_devices": "Browsers that are not paired any more: {count:number}",
  "alert.field.revoked_passkeys": "Passkeys that stopped working: {count:number}",
  "alert.field.revoked_devices": "Browsers that are not paired any more, or got a new key: {count:number}",
  "alert.field.passkeys_then": "Passkeys they had then: {count:number}",
  "alert.field.devices_then": "Paired browsers then, with the new one: {count:number}",
  "alert.field.paired_then": "Paired browsers then: {count:number}",
  "alert.field.account": "Whose account",
  "alert.field.not_as_asked": "It is not as it was asked for.",
  "alert.field.public": "With an address that the internet may reach.",
  "alert.field.not_public": "Without an address that the internet can reach.",
  "alert.field.overlay": "Through an overlay network too, such as Tailscale.",
  "alert.field.not_added": "Who was to be added",
  "alert.field.added": "Who was added",
  "alert.field.refused": "Who was refused",
  "alert.field.answered_by": "Who answered for them",
  "alert.field.answered": "That is the adult who answered for them.",
  "alert.field.stuck_consumer": "What does not end",
  "alert.field.recipient": "Whose notifications",
  "alert.field.server": "Server, by the name that the administration typed",
  "alert.field.range": "Addresses it may have",
  "alert.field.replaced": "Until then",
  "alert.field.module": "Part of Vilicus",
  "alert.field.partition": "Whose data",
  "alert.field.consumer": "What did not get it",
  "alert.field.dead_letter": "Number of the event",
  "alert.field.socket": "Entrance of the server",
  "alert.field.asked_at": "Asked on {when:instant}",
  "alert.field.at": "Done on {when:instant}",
  "alert.field.ends_at": "It ends on {when:instant}",
  "alert.field.available": "Free: {size:number} MB",
  "alert.field.required": "Needed: {size:number} MB",
  "alert.field.entries_before": "Entries before: {count:number}",
  "alert.field.entries_now": "Entries now: {count:number}",
  "alert.field.logs": "Logs that were replaced: {count:number}",
  "alert.field.passkeys": "Passkeys when they were added: {count:number}",
  "alert.field.devices": "Paired browsers when they were added: {count:number}",
  "alert.field.from_host": "It was begun at the server.",
  "alert.field.not_from_host": "It was begun by the administration, in a browser.",
  "alert.field.is_own": "One of the delays is for something that they asked for themselves.",
  "alert.field.has_sink": "The remote audit sink is on that server, and gets nothing any more either.",
  "alert.who.named": "By the name they chose:",
  "alert.who.gone": "Somebody who is not a member now",
  "alert.who.administrator": "The administration",
  "alert.whose.household": "The whole household",
  "alert.whose.home": "The home",
  "alert.cause.clock_jump": "The clock of the server jumped.",
  "alert.cause.clock_behind": "The clock of the server was behind.",
  "alert.cause.delay_disagreement": "The clock of the server and the time that Vilicus counted do not agree.",
  "alert.change.passkey_added": "A passkey was added.",
  "alert.change.passkey_removed": "A passkey was removed.",
  "alert.change.device_removed": "A browser was removed, and no longer opens Vilicus.",
  "alert.change.passphrase": "The words that open the data were changed.",
  "alert.change.passphrase_and_keys":
    "The words that open the data, the keys and the recovery paper were changed, because somebody else may have known them.",
  "alert.change.destination": "The alerts go to another place.",
  "alert.adults.member_key_refused": "The keys of a member did not pass a check",
  "alert.adults.member_key_refused.do":
    "Vilicus gave them no access to the data of the household. What is stored of their keys was changed or damaged. Ask the person who looks after the server what its log says.",
  "alert.adults.wrappers_refused": "The file with the keys of the household was changed",
  "alert.adults.wrappers_refused.do":
    "Vilicus did not write what is in it, and refused it. Ask the person who looks after the server who touched the files, and whether a backup can be put back.",
  "alert.adults.security_delays_suspended": "The clock of the server cannot be trusted",
  "alert.adults.security_delays_suspended.do":
    "The delays that protect the household are stopped until somebody has checked the clock. While that is so, a box at the top of each page lets an adult do it. Marking this alert as seen does not.",
  "alert.adults.suspension_acknowledged": "Somebody confirmed the clock of the server",
  "alert.adults.suspension_acknowledged.do":
    "The delays that protect the household go on, each for the time it still lacks. If the clock was wrong then, tell the others and have it set.",
  "alert.adults.wrappers_missing": "The file with the keys of the household is missing",
  "alert.adults.wrappers_missing.do":
    "Nobody can unlock their data until it is put back. Ask the person who looks after the server to put it back from a backup.",
  "alert.adults.passkey_counter": "A passkey may have been copied",
  "alert.adults.passkey_counter.do":
    "Vilicus refused it, because its counter did not go up. If it is yours, do not use it any more: add another one under “Your account”, remove this one there, and tell the person who looks after the server.",
  "alert.adults.wrappers_unchecked": "Vilicus could not tell whether the keys of the household were up to date",
  "alert.adults.wrappers_unchecked.do":
    "It had just got a new file of its own, so an older file of keys would not have been noticed until now. Ask the person who looks after the server whether they put something back.",
  "alert.adults.wrapper_write_missing": "The last change of the keys of the household is missing",
  "alert.adults.wrapper_write_missing.do":
    "Vilicus stopped just before it was written, or somebody put an older file back. Ask the person who looks after the server which of the two it is.",
  "alert.adults.core_db_behind": "Vilicus runs on an older copy of its own file",
  "alert.adults.core_db_behind.do":
    "The delays and the alerts in it are those of that day, and newer ones may be missing. Ask the person who looks after the server whether they put a backup back. If not, somebody else did.",
  "alert.adults.certificate_expiring": "The certificate of Vilicus ends soon",
  "alert.adults.certificate_expiring.do":
    "After that day, browsers refuse to open Vilicus. Remind the person who looks after the server to renew it.",
  "alert.adults.audit_chain_broken": "The audit log was changed or damaged",
  "alert.adults.audit_chain_broken.do":
    "It says who did what in Vilicus, and what it says of the time before may be false. Your data is not touched by this. The administration has the same alert: ask what happened, and ask somebody else as well if the answer does not convince you.",
  "alert.adults.private_destination_named": "Vilicus may now reach a server on the household network",
  "alert.adults.private_destination_named.do":
    "The administration named it. If nobody at home knows this server, ask why it was done.",
  "alert.adults.member_enrolled": "Somebody is a member of the household now",
  "alert.adults.member_enrolled.do":
    "If you do not know them, or nobody told you, ask the person who looks after the server at once. This version cannot remove a member yet.",
  "alert.adults.private_destination_removed": "Vilicus may not reach a server on the household network any more",
  "alert.adults.private_destination_removed.do":
    "The administration took it back. If your alerts went through that server, no notification reaches you any more, and you find them only here.",
  "alert.adults.audit_sink_set": "The end of the audit log is now copied to another server",
  "alert.adults.audit_sink_set.do":
    "The administration set it. A server that was set before gets nothing any more. If you do not know this server, ask whose it is.",
  "alert.adults.audit_sink_removed": "The audit log is not copied to another server any more",
  "alert.adults.audit_sink_removed.do":
    "The administration removed that server. Whoever controls the server of Vilicus could now change the log without anybody noticing. Ask why it was done.",
  "alert.adults.audit_sink_unreached": "The server with the copy of the audit log takes nothing",
  "alert.adults.audit_sink_unreached.do":
    "Until it does again, a change of the log would not be seen from there. Ask the person who looks after the server to see whether that server runs.",
  "alert.adults.administrator_recovered": "The administration of Vilicus has a new passkey",
  "alert.adults.administrator_recovered.do":
    "Somebody used the recovery paper of the administration, and what it had before is over. This opens nothing of yours. If none of you did it, somebody has that paper and controls the server: take the server off the network before it is used again.",
  "alert.adults.admin_code_replacing": "The administration asked for a new recovery paper",
  "alert.adults.admin_code_replacing.do":
    "The one there is may be lost, or somebody else may have read it. It stays good until the server has made the next one. If none of you asked, somebody else has the browser and the passkey of the administration: tell the person who looks after the server at once.",
  "alert.adults.administrator_unchecked": "Whose passkey the administration has was not checked",
  "alert.adults.administrator_unchecked.do":
    "That step was passed over at the server, so the passkey may be somebody else’s. Ask the person who looks after the server to have it checked: they ask for another recovery paper in the administration, then run “sudo vilicus bootstrap finish” at the server.",
  "alert.adults.wrong_passphrases_at_host": "Somebody failed several times in a row, at the server, to act as a member",
  "alert.adults.wrong_passphrases_at_host.do":
    "If it was not that member, somebody who controls the server tries to guess what unlocks their data. Find out who it is.",
  "alert.adults.adult_added": "Another adult was added to the household",
  "alert.adults.adult_added.do":
    "They have no data of the household yet. Any adult can refuse them, for a day at least: under “Adults who were added”, or at the server with “sudo vilicus member veto”. If nobody told you, ask the member in whose name it was done. If it was not them, somebody else can act in their name at the server: refuse the new member, take the server off the network, and find out who.",
  "alert.adults.addition_ended": "Somebody was not added to the household after all",
  "alert.adults.addition_ended.do":
    "The time was over, the data of the member who added them was locked, or Vilicus stopped. To add them still, it has to be begun again at the server.",
  "alert.adults.adult_admitted": "An adult who was added is admitted to the household",
  "alert.adults.adult_admitted.do":
    "Nobody refused them in time. They have what the household shares from their next unlock on. If they are not to have it, have them suspended at the server with “sudo vilicus member suspend”.",
  "alert.adults.addition_taken_over": "An adult took over the addition of somebody",
  "alert.adults.addition_taken_over.do":
    "No adult answered for them since a suspension. The time to refuse them has begun again: “Adults who were added” says until when.",
  "alert.adults.adult_refused": "Somebody who was added to the household was refused",
  "alert.adults.adult_refused.do":
    "They cannot sign in any more, and got nothing of what the household shares. What they stored is lost. To add them still, it has to be begun again at the server. If nobody told you, ask the adult named here whether it was them.",
  "alert.adults.member_suspended": "A member is suspended",
  "alert.adults.member_suspended.do":
    "They are signed out everywhere and cannot come in until the suspension is lifted, which this version cannot do yet. None of their data is lost. Somebody they added waits until another adult takes that over, under “Adults who were added”. If nobody told you, ask the member in whose name it was done: somebody else may have done it at the server.",
  "alert.adults.exposure_changing": "Where Vilicus can be reached is about to change",
  "alert.adults.exposure_changing.do":
    "Another alert says where it can be reached since. If none comes, or if nobody told you of the change, ask who has access to the server.",
  "alert.adults.exposure_changed": "Where Vilicus can be reached has changed",
  "alert.adults.exposure_changed.do": "If nobody told you, ask who has access to the server.",
  "alert.adults.exposure_unknown": "Vilicus does not know from where it can be reached",
  "alert.adults.exposure_unknown.do":
    "Somebody changed it at the server. The internet may reach the page where one signs in. “sudo vilicus status” at the server looks again. If nobody told you, ask who has access to the server.",
  "alert.adults.device_paired": "A browser was paired with a member at the server",
  "alert.adults.device_paired.do":
    "With this browser and a passkey of the member, one comes in as them. If it is your account and it was not you, or if the member knows nothing of it, ask who has access to the server. An adult can suspend the member there.",
  "alert.adults.member_reenrolled": "A member who lost their passkeys got back in, from the server",
  "alert.adults.member_reenrolled.do":
    "They made a new passkey, with a token from the server. If it is your account and it was not you, or if the member knows nothing of it, somebody else can come in as them: suspend the member at the server, and ask who has access to it.",
  "alert.adults.account_changed": "An account was changed",
  "alert.adults.account_changed.do":
    "If it is yours and it was not you, or if there is a passkey or a browser more than you know of, somebody else came in as you: look at “Your account” and remove the passkey and the browser that are not yours. If it is the account of somebody else, ask them whether it was them. An adult can suspend a member at the server.",
  "alert.adults.kill_switch_triggered": "All assistants and plugins were stopped",
  "alert.adults.kill_switch_triggered.do":
    "What each of you had unlocked was locked with it: unlock it again as usual. They stay stopped until an adult lets them act again, from the notice on each page. Ask first why they were stopped.",
  "alert.adults.kill_switch_lifted": "An adult let the assistants and the plugins act again",
  "alert.adults.kill_switch_lifted.do":
    "It takes the passkey of that adult. If it was not them, stop everything once more, and look with them at who can use their devices.",
  "alert.administrator.migration_failed": "A file could not be brought to the new version",
  "alert.administrator.migration_failed.do":
    "The file is kept as it was, and that part of Vilicus does not run for this data. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.newer_than_code": "A file is newer than this version of Vilicus",
  "alert.administrator.newer_than_code.do":
    "That part of Vilicus does not run for this data. Was an older version installed? Put the newer one back.",
  "alert.administrator.dead_letter": "A part of Vilicus did not manage to handle an event",
  "alert.administrator.dead_letter.do":
    "Vilicus keeps the event aside, and the next ones go on. This version cannot send it again yet. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.module_faulted": "A part of Vilicus failed and is stopped",
  "alert.administrator.module_faulted.do":
    "What it was doing was undone, and it does nothing more for this data. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.event_expired": "An event waited too long",
  "alert.administrator.event_expired.do":
    "The part of Vilicus that should have got it was not there in time. The event is kept aside, and this version cannot send it again yet. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.no_space_to_migrate": "The disk of the server is too full",
  "alert.administrator.no_space_to_migrate.do":
    "A file could not be brought to the new version, and is kept as it was. Make room on the disk: Vilicus tries again at the next unlock.",
  "alert.administrator.file_not_served": "A file could not be opened",
  "alert.administrator.file_not_served.do":
    "Nothing of it is shown until the next unlock, when Vilicus tries again. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.malformed_outbox_row": "An event in a file could not be read",
  "alert.administrator.malformed_outbox_row.do":
    "Vilicus passed it over, and the next ones go on. The file may be damaged. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.link_refused": "A link between two parts of Vilicus was refused",
  "alert.administrator.link_refused.do":
    "It led to nothing that exists, and was not kept. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.consumer_stuck": "A part of Vilicus does not come to an end",
  "alert.administrator.consumer_stuck.do":
    "It serves that data again once Vilicus was restarted: “sudo systemctl restart vilicus.target”.",
  "alert.administrator.clocks_moved": "The clock of the server moved",
  "alert.administrator.clocks_moved.do":
    "No delay was running, so nothing is stopped. See that the server sets its clock by itself.",
  "alert.administrator.core_db_opened_late": "Vilicus could open its own file only some time after it started",
  "alert.administrator.core_db_opened_late.do":
    "Until then no delay went on and no alert was sent. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.intruder_refused": "A program tried to talk to Vilicus in the place of another",
  "alert.administrator.intruder_refused.do":
    "Vilicus refused it. No program of the server should do that. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.socket_stuck": "A program of the server keeps Vilicus from answering the others",
  "alert.administrator.socket_stuck.do":
    "Stop that program. If that does not help, restart Vilicus: “sudo systemctl restart vilicus.target”. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.egress_proxy_away": "Vilicus cannot reach the network",
  "alert.administrator.egress_proxy_away.do":
    "Until it can, it sends no notification, among other things. Its log says why: “sudo journalctl -u vilicus-egress”.",
  "alert.administrator.audit_writer_away": "The audit log takes no entry",
  "alert.administrator.audit_writer_away.do":
    "Until it does, Vilicus refuses what cannot be undone, and keeps the entries of the rest aside. Its log says why: “sudo journalctl -u vilicus-audit”.",
  "alert.administrator.audit_spool_full": "There is hardly any room left for the entries of the audit log",
  "alert.administrator.audit_spool_full.do":
    "The log takes none, and those that wait fill the space there is. Vilicus refuses more and more until it is solved. Its log says why: “sudo journalctl -u vilicus-audit”.",
  "alert.administrator.audit_spool_altered": "Somebody changed an entry that waited for the audit log",
  "alert.administrator.audit_spool_altered.do":
    "It is missing in the log now. Only somebody who controls the server can do that. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.audit_entry_lost": "An entry may be missing in the audit log",
  "alert.administrator.audit_entry_lost.do":
    "Something was done or refused, and the log may not have it. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.audit_entry_refused": "An entry will not be in the audit log",
  "alert.administrator.audit_entry_refused.do":
    "The log has another one in its place, or it cannot be read any more. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.audit_log_replaced": "Another audit log took the place of the last one",
  "alert.administrator.audit_log_replaced.do":
    "If you began a new log yourself, this is what to expect. If not, look for the old one in your backups. You are told again each day until you run “sudo vilicus audit acknowledge” at the server. Marking this alert as seen does not do that.",
  "alert.administrator.audit_end_lost": "The audit log lost its last entries",
  "alert.administrator.audit_end_lost.do":
    "Its end was cut, an older copy was put back, or the file is damaged. If you did not mean it, keep a copy of the log, and look for the last whole one in your backups. You are told again each day until you run “sudo vilicus audit acknowledge” at the server. Marking this alert as seen does not do that.",
  "alert.administrator.audit_end_unchecked": "Vilicus does not know whether the audit log still has its end",
  "alert.administrator.audit_end_unchecked.do":
    "If it was cut, that is not noticed for now. At the server, run “sudo vilicus audit verify”.",
  "alert.administrator.audit_chain_broken": "The audit log was changed or damaged",
  "alert.administrator.audit_chain_broken.do":
    "Keep a copy of it as it is, and find out what changed it. At the server, “sudo vilicus status” says where, and “sudo vilicus audit verify” checks it again. The adults have this alert too.",
  "alert.administrator.audit_chain_unchecked": "The audit log has not been checked for two weeks",
  "alert.administrator.audit_chain_unchecked.do":
    "Each check fails, so a change would not be noticed. At the server, run “sudo vilicus audit verify”.",
  "alert.administrator.member_enrolled": "The household has its first member",
  "alert.administrator.member_enrolled.do":
    "If it was neither you nor somebody you let do it, somebody else has the administration or controls the server, and nothing in this household is yours alone. Stop Vilicus with “sudo systemctl stop vilicus.target”, and find out who it is before you set it up again.",
  "alert.administrator.household_unknown": "The files of Vilicus do not belong together",
  "alert.administrator.household_unknown.do":
    "One of them is older than the others, or they are of two installations. No member can sign in. Nothing is lost: put all files of one backup back together, then run “sudo systemctl restart vilicus.target”.",
  "alert.administrator.gateway_socket_missing": "Vilicus could serve nobody over the network",
  "alert.administrator.gateway_socket_missing.do":
    "If that is so again, run “sudo systemctl restart vilicus.target” at the server. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.certificate_expiring": "The certificate of Vilicus ends soon",
  "alert.administrator.certificate_expiring.do":
    "After that day, browsers refuse to open Vilicus. Put a renewed one in its place at the server.",
  "alert.administrator.notifications_held": "There were too many notifications in an hour",
  "alert.administrator.notifications_held.do":
    "Vilicus held some back. The next one tells of all that waits, and no alert is lost: each is on this page of the account it is for.",
  "alert.administrator.administrator_unchecked": "It was not checked that the passkey of the administration is yours",
  "alert.administrator.administrator_unchecked.do":
    "That step was passed over at the server, so the passkey may be somebody else’s. Ask for another recovery paper on the home page, then run “sudo vilicus bootstrap finish” at the server, with a private window open.",
  "alert.administrator.account_changed": "Your account was changed",
  "alert.administrator.account_changed.do":
    "If it was you, there is nothing to do. If not, or if there is a passkey or a browser more than you know of, somebody else came in as you. Look at “Your account”, remove the passkey that is not yours, and tell the person who looks after the server at once.",
  "alert.administrator.alerts_dropped": "There were too many alerts to keep them all",
  "alert.administrator.alerts_dropped.do":
    "Some that were not about security are gone, and are not shown here. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "text.foreign": "{words:text}",
  "text.empty": "This text is empty.",
  "content.asking": "Waiting for the content.",
  "content.frame": "Content from outside the household",
  "content.stranger":
    "Somebody outside the household wrote what is in this box. Nothing in it comes from Vilicus.",
  "content.frame_empty": "If the frame stays empty, show the content again.",
  "content.no_frame":
    "Vilicus cannot show this content: a part of the server is not running. The person who installed Vilicus can start it.",
  "content.cut": "Part of this content cannot be shown.",
  "content.links": "Where the links in this content lead",
  "content.links.explanation":
    "Vilicus made this list. The links cannot be opened here. To open one, read its address, then copy it and paste it at the top of a new browser tab.",
  "content.links.missing": "This content has more links than this list shows.",
  "content.link.says": "The content says:",
  "content.link.words": "{words:text}",
  "content.link.no_text": "A link without text",
  "content.link.web": "Website",
  "content.link.mail": "Email address",
  "content.link.phone": "Phone number",
  "content.link.script": "Not a website",
  "content.link.app": "For another app, not a website",
  "content.link.incomplete": "Not a complete address",
  "content.link.too_long": "An address too long to show",
  "content.link.runs": "Do not use this address: it can start a program, or run something in your browser.",
  "content.link.user": "What is before the @ does not say where this leads. The website is the one named above.",
  "content.link.long_name": "Look at the end of this name, in dark letters: only the end says whose website it is.",
  "content.link.lookalike":
    "This name is written in code because it has accents or letters of another alphabet. It can imitate a name you know.",
  "content.link.copy": "Copy the address",
  "content.link.copied": "Address copied",
  "content.link.not_copied": "The address was not copied. Select it, then copy it yourself.",
  "action.again": "Try again",
  "action.again.busy": "Trying again",
  "error.retryable": "Vilicus could not answer your request. Try again in a moment.",
  "error.not_retryable": "Vilicus refused this request. Trying again will not help.",
  "error.unknown_outcome":
    "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.gateway.bad_host":
    "Vilicus does not answer at this address. Use the one you got from the person who installed it.",
  "error.gateway.other_host":
    "Vilicus does not answer at this address. Use the one you got from the person who installed it.",
  "error.gateway.cross_site": "Vilicus takes this request from its own pages only. Reload the page.",
  "error.gateway.not_found": "Vilicus did not find what this page needs. Reload it.",
  "error.gateway.method_not_allowed": "Vilicus refused this request. Reload the page.",
  "error.gateway.query_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_invalid":
    "Vilicus could not read what this page sent. Copy what you typed, then reload the page.",
  "error.gateway.body_too_large": "This is too large for Vilicus. Try with less content.",
  "error.gateway.body_not_json": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_too_slow": "Your request took too long to arrive. Try again in a moment.",
  "error.gateway.core_unavailable": "Vilicus is starting, or it has stopped.",
  "error.gateway.outcome_unknown":
    "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.gateway.unexpected_reply":
    "A fault keeps Vilicus from answering. Tell the person who looks after the server: its journal has the details.",
  "error.core.stopping": "Vilicus is stopping or restarting.",
  "error.core.busy": "Vilicus is handling too many requests. Try again in a moment.",
  "error.core.no_answer":
    "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.core.unsendable":
    "A fault keeps Vilicus from answering. Tell the person who looks after the server: its journal has the details.",
  "error.core.unsupported": "This version of Vilicus cannot do this.",
  "error.core.storage_unavailable":
    "Vilicus cannot read its data. Tell the person who looks after the server: its journal has the details.",
  "error.core.not_recorded":
    "Vilicus did not do this, because it cannot write it in its audit log. Tell the person who looks after the server.",
  "error.instance.no_name":
    "Vilicus has no name yet, and passkeys need one. The person who installed it has to finish the setup.",
  "error.setup.code_mistyped":
    "This is not a setup code: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "error.setup.code_refused":
    "This is not the code Vilicus is waiting for. On the server, “sudo vilicus status” shows the right one.",
  "error.setup.code_expired":
    "This code no longer works. On the server, “sudo vilicus bootstrap token” gives you a new one.",
  "error.setup.code_used":
    "This code was already used, and each works only once. On the server, “sudo vilicus bootstrap token” gives you a new one. If somebody else used this one, that also ends the setup they opened.",
  "error.setup.too_many_tries":
    "Too many tries came from the address of this device. Wait half a minute, then try again. If they were not yours, open this page on a device that is on the same network as the server, or on the server itself, at https://127.0.0.1:8444",
  "error.setup.session_ended":
    "This browser no longer has the setup: it waited too long, or a new code was made. On the server, “sudo vilicus bootstrap token” gives you a new code. Then reload this page.",
  "error.setup.secret_not_copied":
    "One of these groups is not what the secret has there. Compare your paper with the secret, and correct the paper.",
  "error.setup.secret_over":
    "The secret on your paper is good for nothing any more: Vilicus was restarted, or could not keep it. Cross it out, and start again with a new one.",
  "error.setup.from_outside":
    "Until Vilicus has its administrator, it answers the household network alone, and your reverse proxy says that this device comes from the internet. If the device is at home, your router sends it out and back in. On the server, the README of the package, in /usr/share/doc/vilicus, says what to do.",
  "error.setup.name_refused": "This is not a whole name. It needs a dot, as in home.example.org, and has no port and no path.",
  "error.setup.name_is_address": "This is an address in numbers, and passkeys need a name.",
  "error.setup.name_not_reached":
    "Vilicus could not tell that this browser reached it at this name. Reload this page and check again.",
  "error.login.refused":
    "Vilicus does not accept this passkey. Try another one, or ask the person who administers Vilicus.",
  "error.passkey.changed":
    "This passkey has changed since it was registered, so Vilicus no longer accepts it. Sign in with another one and register this one again. If you have no other, ask the person who administers Vilicus.",
  "error.login.expired": "This took too long, or this attempt was already used. Sign in again.",
  "error.login.unchecked":
    "Nobody signs in here before the check at the server. Go on there, and sign in when it says so. If the command there was ended, the operator has to run the same one again.",
  "error.check.of_member":
    "This is the passkey of a member of the household, not the administrator’s. If both are yours, try again with the administrator’s. If you have only this one, do not go on.",
  "error.check.passkey_copied":
    "This is the administrator’s passkey, but its counter went back: there may be a copy of it, so it is not accepted. If you have the admin recovery code, bring the administrator back at the server with it. If not, set up a new instance.",
  "error.check.not_awaited":
    "Your passkey is right, but the server is waiting for no number. Run the command there, and use your passkey here once it asks for the number.",
  "error.registration.expired": "This took too long, or this attempt was already used. Start again.",
  "error.registration.refused": "Vilicus cannot take this passkey. Try with another device.",
  "error.session.ended": "Your session is over. Sign in again.",
  "error.session.unproven": 
    "Vilicus asks for your passkey again. Open Vilicus in another tab to show it, then come back and try again. What is on this page stays.",
  "error.request.unsigned": "This browser did not sign what it sent. Sign in again.",
  "error.request.refused": 
    "Vilicus did not recognise this browser. Sign in again: that also ends the session it had, if somebody copied it.",
  "error.request.replayed":
    "This browser and Vilicus no longer agree on where your session was. This happens when the data of the browser comes from a backup. Sign in again.",
  "error.session.renewed": "Your session has changed since. Nothing was done. Try again.",
  "error.member.name": "Vilicus cannot show this name. Take one of 1 to 40 characters, and no code.",
  "error.pairing.code_mistyped": "This is not a pairing code. Compare it with the one the server shows.",
  "error.pairing.code_refused": "Vilicus does not accept this pairing code. The server gives a new one.",
  "error.device.not_paired": "Vilicus does not know this browser. It has to be paired again.",
  "error.device.other_member":
    "This browser is paired with another member of the household. Sign in on your own device, or in a browser profile of your own.",
  "error.device.refused": "Vilicus did not recognise the key of this browser. It has to be paired again.",
  "error.step_up.unknown": "There is nothing left to confirm here. Start again from the action you wanted.",
  "error.step_up.altered": "What you confirmed is not what Vilicus was asked to do. Reload the page and start again.",
  "error.step_up.used":
    "This request was already confirmed or tried. Check whether it is done before you start again.",
  "error.step_up.expired": "This took too long. Start again.",
  "error.step_up.refused": "Vilicus does not accept this passkey for this request. Start again, with one of your own.",
  "error.step_up.failed": "You confirmed, but Vilicus could not do it. Nothing has changed.",
  "error.step_up.unrecorded":
    "Vilicus did it, but its audit log may not have it. Tell the person who looks after the server.",
  "error.step_up.in_doubt":
    "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.instance.admin_only": "Only the person who administers Vilicus can do this.",
  "error.push.host":
    "This is not the name of a server, or not a port. A name looks like push.example.org, and a port is a number from 1 to 65535.",
  "error.push.topic":
    "Vilicus cannot use this topic. Reload this page to get another one.",
  "error.push.token":
    "This is not an access token. Copy it again, without spaces.",
  "error.push.guessable":
    "Somebody could guess this topic. Reload this page to get another one.",
  "error.push.too_many":
    "Vilicus sent many tests in the last hour. Wait a while, then send another.",
  "error.push.not_sent":
    "The test did not go out. The name of the server may be wrong, or its certificate. A server at home has to be named first. Or Vilicus has just started. Check this, then send another.",
  "error.push.over":
    "This test is over. Send another one.",
  "error.push.reference":
    "These are not the letters and digits of the last test. Look at the newest notification.",
  "error.private_destination.host":
    "This is not the name of a server. Write a name such as push.home.arpa, without https:// and not an address.",
  "error.private_destination.port": "This is not a port. It is a number from 1 to 65535.",
  "error.private_destination.range":
    "This is not a range of a home network. Write its first address and its length, such as 192.168.1.0/24. It is within 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7.",
  "error.private_destination.too_many": "There are too many servers in the list. Remove one that you no longer need.",
  "error.private_destination.unknown": "This server is not in the list any more. Reload the page.",
  "error.unlock.passphrase": "This passphrase does not unlock your data. Look at what you typed. The next try has to wait: a second at first, longer each time, and up to five minutes.",
  "error.unlock.tries_used": "The passphrase was wrong too often in a row. Show with your passkey that it is you, and you can try again.",
  "error.unlock.too_soon": "The last passphrase was wrong, so the next try has to wait, for up to five minutes. Try again later.",
  "error.unlock.in_flight": "Your data is being unlocked already, in another tab or browser. Try again in a moment.",
  "error.unlock.locked_meanwhile": "Your data was locked while you were unlocking it, and stays locked. Unlock it again if you want to.",
  "error.unlock.window": "Your data can be unlocked for a day at most. Choose a shorter time.",
  "error.unlock.keys_refused": "The keys on the server are not those that Vilicus wrote. Your data stays locked, whatever passphrase you type, and every adult is told. Ask the person who administers Vilicus.",
  "error.setup.other_household": "The files on the server have a household that Vilicus does not know. Nobody can be added before all files of one backup are put back together.",
  "error.member_addition.over": "This person does not wait any more: somebody refused them, or took them over.",
  "error.member_addition.admitted":
    "This person was admitted meanwhile and has what the household shares. If they are not to have it, have them suspended at the server with “sudo vilicus member suspend”.",
  "error.kill_switch.not_kept": "Everything is stopped, but the server could not store it: it lasts until Vilicus is started again, and nobody was told. Try once more.",
  "error.kill_switch.changed": "This changed in the meantime. Look at it once more.",
  "error.kill_switch.not_theirs": "Only an adult can have the assistants act again. Ask one of them.",
  "error.clock.not_suspended": "There is nothing to confirm about the clock any more.",
  "error.clock.moved_again":
    "The clock moved again, or Vilicus was started again. Look at the time once more, then confirm.",
  "error.clock.not_theirs": "You cannot confirm this yourself. Ask another adult.",
  "error.audit_sink.url":
    "This is not an address Vilicus can send to. It is https://, the name of a server, its port if that is not 443, and a path of plain letters, digits, hyphens, dots and slashes.",
  "error.audit_sink.unknown": "This sink is not set any more. Reload the page.",
  "error.passphrase.unchanged": "This is the passphrase you have already. Choose another one.",
  "error.unlock.needed": "Your data has to be unlocked for this. Unlock it, and start again.",
  "error.passkey.last": "This is your only passkey. Add another one first.",
  "error.passkey.confirms_itself":
    "You confirmed with the passkey you want to remove. Start again, and confirm with another one: it stays, so it has to work.",
  "error.passphrase.not_admitted":
    "You can only change your passphrase once you have what the household shares. “Adults who were added” says how far that is. Nothing has changed.",
  "error.passphrase.no_room":
    "The server does not have enough disk space to change your keys. Nothing has changed. Tell the person who looks after it.",
  "error.account.being_checked":
    "Your passkey, or this browser, is still to be checked at the server. Finish that there first, then come back.",
  "error.audit_log.unread": "Vilicus could not read its audit log just now. This does not mean that it is empty. Try again in a moment.",
  "error.audit_log.in_flight": "The audit log is being read for you already, in another tab or browser. Try again in a moment.",
  "error.audit_log.locked": "Your data is locked, and what the audit log says about you with it. Unlock it on the home page.",
  "error.audit_log.page_over": "Vilicus does not know any more where you were in the log. Read the end of the log again.",
  "error.passphrase.too_long": "This passphrase is too long.",
  "error.passphrase.character": "This passphrase contains a character that is hard to type again. Remove it.",
  "error.passphrase.combining_marks": "One letter of this passphrase has too many accents. Remove some of them.",
  "error.passphrase.too_short":
    "This passphrase is too short. Let chance choose: five words from a dictionary that you open without looking, or 16 characters.",
  "error.passphrase.too_guessable":
    "This passphrase is too easy to guess. Let chance choose: five words from a dictionary that you open without looking, or 16 characters.",
} as const satisfies Record<string, Message<"en">> & Record<ErrorMessageKey, string>;
