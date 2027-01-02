import type { en } from "./en.ts";
import type { Translation } from "./message.ts";

/** The texts in French. web/README.md says how they are written. */
export const fr = {
  "name": "Vilicus",
  "page.title": "{page:text} - Vilicus",
  "page.loading":
    "Vilicus se charge. Si cette page ne change pas, recharge-la. Il faut JavaScript et un navigateur à jour.",
  "page.not_found": "Page introuvable",
  "not_found.explanation": "Il n’y a rien à cette adresse.",
  "not_found.home": "Aller à l’accueil",
  "instance.asking": "Un instant",
  "instance.asking.explanation": "En attente d’une réponse de Vilicus.",
  "instance.not_set_up": "La configuration n’est pas terminée",
  "instance.not_set_up.explanation":
    "Vilicus n’a pas encore d’administrateur. La personne qui l’a installé doit terminer la configuration\u202f: sur le serveur, «\u202fsudo vilicus status\u202f» dit comment.",
  "setup.code_needed": "Configurer Vilicus",
  "setup.code_needed.explanation":
    "Vilicus est installé, et personne ne l’administre encore. Un code que seul le serveur montre prouve que c’est le tien. Si tu n’as pas installé Vilicus, ferme cette page.",
  "setup.step.command": "Dans un terminal sur le serveur, lance cette commande\u202f:",
  "setup.command.status": "sudo vilicus status",
  "setup.command.token": "sudo vilicus bootstrap token",
  "setup.command.restart": "sudo vilicus bootstrap restart",
  "setup.command.certificate":
    "sudo install -D -m u=rw,go= fullchain.pem /etc/credstore/vilicus.tls-certificate",
  "setup.command.key": "sudo install -D -m u=rw,go= privkey.pem /etc/credstore/vilicus.tls-key",
  "setup.command.gateway": "sudo systemctl reload-or-restart vilicus-gateway",
  "setup.step.fingerprint":
    "Elle montre une empreinte SHA-256. Le certificat de cette page doit avoir la même. Si elles sont différentes, arrête-toi là\u202f: cette page n’est pas celle de ton serveur.",
  "setup.fingerprint.how": "Comment la trouver\u202f?",
  "setup.fingerprint.where":
    "L’avertissement à côté de l’adresse de cette page mène à son certificat, et les empreintes sont parmi ses détails.",
  "setup.fingerprint.compare": "Compare-les en entier. Les deux-points et les majuscules ne comptent pas.",
  "setup.fingerprint.chrome":
    "Chrome en montre deux, en minuscules et sans deux-points. Prends celle du certificat, pas celle de la clé publique.",
  "setup.fingerprint.firefox": "Firefox la coupe\u202f: clique dessus pour la voir en entier.",
  "setup.step.code": "Elle montre un code de configuration. Tape-le ici.",
  "setup.code": "Code de configuration",
  "setup.code.hint":
    "Les majuscules, les espaces et les tirets ne comptent pas. Le code sert une seule fois, et le serveur dit combien de temps il reste valable.",
  "setup.open_it": "Commencer la configuration",
  "setup.trying": "Vérification du code.",
  "setup.code_in_doubt":
    "Vilicus n’a pas répondu. Réessaie. S’il dit alors que le code a déjà servi, demandes-en un nouveau au serveur\u202f: sudo vilicus bootstrap token",
  "setup.hand": "Prépare d’abord",
  "setup.hand.name":
    "Un nom pour Vilicus, comme home.example.org, et un certificat pour ce nom. La page suivante dit où les obtenir.",
  "setup.hand.device":
    "L’appareil avec lequel tu administreras Vilicus, avec un verrouillage d’écran ou une clé de sécurité.",
  "setup.hand.phone":
    "Un téléphone avec une application qui montre des notifications, ou ton propre serveur de notifications. Vilicus doit pouvoir t’alerter quand aucune page n’est ouverte.",
  "setup.hand.paper": "De quoi noter sur papier deux codes, montrés une seule fois.",
  "setup.proxy_silent":
    "Ton proxy inverse ne dit pas d’où viennent les visiteurs, donc Vilicus ne peut pas refuser ceux d’internet. Garde le proxy fermé à internet tant que Vilicus n’a pas d’administrateur.",
  "setup.admin_needed": "Crée ta clé d’accès",
  "setup.admin_needed.explanation":
    "Avec elle, tu deviens l’administrateur. Seul ce navigateur peut continuer la configuration. Ton appareil crée maintenant une clé d’accès, avec laquelle tu te connecteras désormais. Il n’y a pas de mot de passe.",
  "setup.swap_accepted":
    "Cette machine a un swap qui n’est pas chiffré, ou dont on ne le sait pas. Quelqu’un a accepté sur le serveur que Vilicus démarre avec\u202f: des clés et des données ouvertes peuvent donc se retrouver en clair sur son disque. Sur le serveur, «\u202fsudo vilicus status\u202f» dit ce qui a été accepté.",
  "setup.admin.before": "Avant de continuer",
  "setup.admin.browser":
    "Prends le navigateur avec lequel tu administreras Vilicus, et pas une fenêtre privée. Vilicus connaîtra ce navigateur, et aucun autre pour l’instant.",
  "setup.admin.device": "Ton appareil te demande ton empreinte, ton visage ou son code.",
  "setup.admin.server":
    "Reste près du serveur, ou connecté à lui. L’étape suivante s’y passe, et avant elle rien ne remplace une clé d’accès perdue.",
  "setup.admin.make": "Créer ma clé d’accès",
  "setup.admin.not_given":
    "Ton appareil n’a pas créé de clé d’accès. Tu as annulé, cela a pris trop de temps, ou cet appareil ne peut pas en garder. Réessaie, ou prends une clé de sécurité.",
  "setup.admin.no_storage":
    "Ce navigateur ne garde rien pour Vilicus, et tu ne pourrais pas te connecter avec lui. Quitte la fenêtre privée, ou autorise ce site à garder des données, puis recharge cette page.",
  "setup.admin.in_doubt":
    "Vilicus n’a pas répondu, et n’a peut-être rien enregistré. Recharge cette page. Si elle propose de nouveau de créer la clé d’accès, fais-le, et supprime la première de ton appareil.",
  "setup.admin_made": "Passe sur le serveur",
  "setup.admin_made.explanation":
    "Vilicus a son administrateur. Tant que l’étape suivante n’est pas faite, rien ne remplace une clé d’accès perdue.",
  "setup.made.sign_in":
    "Le serveur te fait d’abord vérifier ta clé d’accès dans une fenêtre privée. Ferme ici tous les onglets de Vilicus, celui-ci aussi. À la fin, il te demande de te connecter avec ce navigateur\u202f: ouvre l’adresse de Vilicus dans un nouvel onglet, et recharge-la avec le bouton du navigateur, en tenant la touche Maj si tu en as une. Cela écarte une ancienne page que ton navigateur a pu garder.",
  "setup.made.refused": "Vilicus n’accepte pas ta clé d’accès",
  "setup.made.refused.explanation":
    "Vilicus a un seul administrateur, et le serveur n’a pas encore confirmé qui c’est. Si cette clé d’accès est bien celle que tu as créée, quelqu’un d’autre a peut-être mis la sienne à sa place\u202f: ne continue pas cette configuration. Sur le serveur, «\u202fsudo vilicus status\u202f» dit quoi faire.",
  "setup.server": "Continue sur le serveur",
  "setup.server.explanation":
    "Il reste une étape sur le serveur, à faire avant toutes les autres. Elle vérifie que l’administrateur, c’est bien toi, et te donne le code de secours de l’administrateur\u202f: sans lui, rien ne remplace une clé d’accès perdue.",
  "setup.signed_in.explanation":
    "Le serveur attendait seulement que tu te connectes ici, et c’est fait. Continue avec la commande sur le serveur. Si elle ne tourne plus, relance-la\u202f: elle ne demandera rien d’autre.",
  "setup.number": "Tape ce nombre sur le serveur",
  "setup.number.explanation":
    "La commande lancée sur le serveur demande le nombre affiché sur cette page. Elle montre ensuite le code de secours de l’administrateur.",
  "setup.number.words": "{number:text}",
  "setup.number.not_asked":
    "Si le serveur ne demande aucun nombre, ou refuse celui-ci, ne va pas plus loin\u202f: relance la commande sur le serveur. Ne donne ce nombre à personne.",
  "setup.destination": "Choisis où Vilicus t’alerte",
  "setup.destination.explanation":
    "Le code de secours de l’administrateur est valable. Vilicus a maintenant besoin d’un moyen de t’alerter quand aucune page n’est ouverte, par exemple avant la fin de son certificat.",
  "alerts.app": "Reçois les alertes sur ton téléphone",
  "alerts.app.install":
    "Installe l’application ntfy sur ton téléphone. Elle est gratuite, et se trouve dans les magasins d’applications.",
  "alerts.app.subscribe": "Dans l’application, abonne-toi à ce sujet\u202f:",
  "alerts.app.subscribe.own": "Dans l’application, abonne-toi à ce sujet, en y choisissant ton propre serveur\u202f:",
  "alerts.app.allow": "Autorise l’application à montrer des notifications quand le téléphone le demande.",
  "alerts.topic": "Sujet",
  "alerts.topic.words": "{topic:text}",
  "alerts.topic.secret":
    "Vilicus a tiré ce sujet au hasard pour toi. Garde-le pour toi\u202f: qui le connaît voit quand Vilicus t’alerte. Les notifications ne disent pas à propos de quoi.",
  "alerts.server": "Quel serveur transmet les notifications\u202f?",
  "alerts.server.explanation": "Il les porte de Vilicus à ton téléphone. Il voit quand Vilicus t’alerte, et pas à propos de quoi.",
  "alerts.server.app": "ntfy.sh, le serveur de l’application",
  "alerts.server.app.explanation":
    "Un serveur sur internet\u202f: il apprend aussi l’adresse de ta connexion à internet. Rien à installer chez toi.",
  "alerts.server.home": "Un serveur à moi, à la maison",
  "alerts.server.own": "Un serveur à moi, sur internet",
  "alerts.server.own.explanation": "Un serveur à toi est le meilleur choix si tu en as un. Il doit comprendre ce que comprend ntfy, en HTTPS avec TLS 1.3.",
  "alerts.host": "Nom du serveur",
  "alerts.token": "Jeton d’accès, si le serveur en demande un",
  "alerts.home": "Nomme d’abord ton serveur",
  "alerts.home.explanation":
    "Sur le réseau de la maison, Vilicus ne joint que les serveurs que tu nommes. Si c’est déjà fait, continue.",
  "alerts.home.name": "Nommer un serveur de mon réseau",
  "alerts.send": "Envoyer un test",
  "alerts.trying": "Un instant. Cela peut prendre une demi-minute.",
  "alerts.sent_in_doubt":
    "Vilicus n’a pas répondu. Si la notification arrive, continue ici. Sinon, reviens en arrière et envoie un autre test.",
  "alerts.arrived": "Que montre la notification\u202f?",
  "alerts.arrived.explanation":
    "Un test est en route vers ton téléphone. Il finit par 8\u00a0lettres et chiffres entre parenthèses. Ils sont valables 10\u00a0minutes.",
  "alerts.reference": "Les 8\u00a0lettres et chiffres",
  "alerts.check": "Vérifier",
  "alerts.nothing": "Rien n’est arrivé\u202f?",
  "alerts.nothing.explanation":
    "Compare lettre par lettre le sujet de l’application avec celui de Vilicus. Regarde si le téléphone autorise l’application à montrer des notifications. Puis envoie un autre test.",
  "alerts.nothing.back": "Revenir et en envoyer un autre",
  "alerts.kept_in_doubt": "Vilicus n’a pas répondu. Recharge cette page\u202f: elle dit si cette étape est faite.",
  "alerts.changed_in_doubt":
    "Vilicus n’a pas répondu. Reviens à ton compte\u202f: il dit depuis quand les alertes vont là où elles vont.",
  "alerts.back": "Revenir",
  "alerts.confirm":
    "Vilicus y envoie un test. Une fois le test arrivé, tes alertes vont là, et plus à l’endroit d’avant.",
  "alerts.confirm.token": "Avec le jeton d’accès que tu as tapé.",
  "alerts.lost_phone": "Si tu as perdu le téléphone qui reçoit tes alertes, choisis un autre endroit pour elles.",
  "alerts.change": "Changer où Vilicus t’alerte",
  "alerts.change.explanation":
    "Les alertes vont au même endroit que jusqu’ici, tant que le test n’est pas arrivé au nouveau.",
  "alerts.keep": "Ne rien changer",
  "setup.destination_again": "Tu reçois bien tes alertes\u202f?",
  "setup.destination_again.explanation":
    "Le code de secours de l’administrateur t’a permis de revenir. Vilicus t’alerte toujours au même endroit qu’avant, peut-être sur un téléphone que tu as perdu. Vérifie cet endroit, ou choisis-en un autre. En attendant, tu peux te servir de tout le reste.",
  "setup.destination_again.else": "Ou d’abord",
  "alerts.there": "L’endroit où vont tes alertes",
  "alerts.there.explanation": "Vilicus y envoie un test. S’il t’arrive, tape ce qu’il montre.",
  "alerts.there.send": "Y envoyer un test",
  "alerts.there.other": "Choisir un autre endroit",
  "alerts.there.nothing":
    "Le téléphone est peut-être perdu, ou son serveur de notifications ne répond pas. Reviens en arrière pour réessayer ou choisir un autre endroit. Tu peux aussi le faire plus tard\u202f: d’ici là, Vilicus continue d’essayer de t’alerter à l’endroit actuel.",
  "setup.secret": "Note le secret de sauvegarde",
  "setup.secret.explanation":
    "Les sauvegardes de Vilicus sont chiffrées. Si le serveur est perdu, seul ce secret les ouvre\u202f: garde-le ailleurs que sur le serveur.",
  "setup.secret.paper":
    "Prépare de quoi écrire sur papier. Vilicus montre le secret une seule fois, puis t’en demande des morceaux.",
  "setup.secret.what_for": "Personne ne peut te le redonner. Sans lui, aucune sauvegarde ne peut être restaurée.",
  "setup.secret.not_admin_code":
    "Ce n’est pas le code que le serveur t’a montré. Écris sur le papier à quoi sert chacun des deux.",
  "setup.secret.show": "Montrer le secret de sauvegarde",
  "setup.secret.write": "Secret de sauvegarde",
  "setup.secret.words": "{secret:text}",
  "setup.secret.once":
    "Note-le en entier. Ne le prends pas en photo et ne l’enregistre pas sur cet appareil. Si tu quittes cette page maintenant, Vilicus fait un autre secret, et celui-ci ne sert plus à rien.",
  "setup.secret.written": "Je l’ai noté",
  "setup.secret.type": "Tape ces groupes depuis ton papier",
  "setup.secret.group": "Groupe {group:number}",
  "setup.secret.confirm": "Vérifier",
  "setup.secret.see_again": "Revoir le secret",
  "setup.secret.trying": "Un instant. Cela peut prendre quelques secondes.",
  "setup.secret.in_doubt":
    "Vilicus n’a pas répondu. Recharge cette page. Si elle propose encore de montrer un secret, celui de ton papier ne sert plus à rien\u202f: recommence avec un nouveau.",
  "setup.finished": "Vilicus est prêt",
  "setup.finished.explanation":
    "L’administrateur, les alertes et le secret de sauvegarde sont prêts. Il reste à ajouter le premier membre du foyer.",
  "setup.second_passkey":
    "Tu as une seule clé d’accès. Si tu la perds, le code de secours de l’administrateur est le seul moyen de revenir. Une deuxième clé d’accès, sur un autre appareil, serait plus sûre. Tu peux l’ajouter sous «\u202fTon compte\u202f».",
  "recovery.title": "Revenir comme administrateur",
  "recovery.explanation":
    "Cette page sert à l’administrateur de Vilicus qui a perdu sa clé d’accès. Si ce n’est pas toi, ferme-la.",
  "recovery.code_never_here":
    "Ne tape jamais le code de secours de l’administrateur sur cette page. Il se tape uniquement sur le serveur.",
  "recovery.command": "sudo vilicus admin recover",
  "recovery.step.code": "Là-bas, tape le code de secours de l’administrateur, celui de ton papier.",
  "recovery.step.token": "Le serveur montre alors un jeton d’administrateur. C’est ce jeton que tu tapes ici.",
  "recovery.token": "Jeton d’administrateur",
  "recovery.token.hint":
    "Il est fait de groupes de quatre caractères. Les majuscules, les espaces et les tirets ne comptent pas. Il sert une seule fois, et le serveur dit combien de temps il reste valable. Si tu l’as déjà tapé dans ce navigateur, tape-le encore.",
  "recovery.token.give": "Continuer",
  "recovery.token.trying": "Vérification du jeton.",
  "recovery.token.is_code":
    "On dirait le code de secours de l’administrateur. Il n’a pas été envoyé. Tape-le uniquement sur le serveur, qui te donne ensuite un jeton pour cette page.",
  "recovery.token.mistyped":
    "Ce n’est pas un jeton d’administrateur\u202f: un caractère est faux, manque ou est en trop. Compare-le avec celui que montre le serveur.",
  "recovery.token.refused":
    "Vilicus n’attend pas ce jeton. Sur le serveur, «\u202fsudo vilicus admin recover\u202f» t’en donne un.",
  "recovery.token.expired":
    "Ce jeton n’est plus valable. Sur le serveur, «\u202fsudo vilicus admin recover\u202f» t’en donne un nouveau.",
  "recovery.token.used":
    "Ce jeton a déjà servi, et chacun ne sert qu’une fois. Sur le serveur, «\u202fsudo vilicus admin recover\u202f» t’en donne un nouveau. Si quelqu’un d’autre a utilisé celui-ci, cela lui ferme aussi la porte.",
  "recovery.too_many_tries":
    "Trop d’essais sont venus de l’adresse de cet appareil. Attends une demi-minute, puis réessaie. Le jeton reste valable pendant ce temps.",
  "recovery.ended":
    "Ce navigateur ne peut plus créer la clé d’accès\u202f: il a trop attendu, ou un nouveau jeton a été fait. Sur le serveur, «\u202fsudo vilicus admin recover\u202f» te donne un nouveau jeton.",
  "recovery.in_doubt": "Vilicus n’a pas répondu. Réessaie.",
  "recovery.passkey.in_doubt":
    "Vilicus n’a pas répondu\u202f: on ne sait pas encore si ta nouvelle clé d’accès est enregistrée. Réessaie\u202f: Vilicus regarde alors cette même clé d’accès, et tu n’en crées pas d’autre.",
  "recovery.passkey.not_known":
    "On ne sait pas si ta nouvelle clé d’accès est enregistrée. Sur le serveur, «\u202fsudo vilicus status\u202f» dit si l’administrateur est revenu. Dans les deux cas, continue là-bas avec «\u202fsudo vilicus admin recover\u202f», avec le même code\u202f: tu reçois un nouveau jeton.",
  "recovery.passkey": "Crée ta nouvelle clé d’accès",
  "recovery.passkey.former":
    "Dès qu’elle est enregistrée, toutes tes anciennes clés d’accès cessent de marcher, et toutes tes sessions prennent fin. Les adultes du foyer sont prévenus. Un appareil qui garde une ancienne clé peut te proposer les deux\u202f: prends la plus récente, et supprime l’ancienne.",
  "recovery.passkey.browser":
    "Prends le navigateur avec lequel tu administreras Vilicus, et pas une fenêtre privée.",
  "recovery.made.explanation":
    "Ta nouvelle clé d’accès est enregistrée, et les anciennes ne marchent plus. Tu ne peux rien faire d’autre dans Vilicus tant que le serveur n’a pas vérifié que c’est bien toi. Ton code de secours de l’administrateur reste valable jusqu’à ce que le serveur te donne le suivant.",
  "recovery.server.explanation":
    "Il reste une étape sur le serveur, à faire avant toutes les autres. Elle vérifie que c’est bien toi, et te donne le prochain code de secours de l’administrateur. Celui que tu as reste valable jusque-là. Si quelqu’un d’autre a pu le lire, fais-la tout de suite.",
  "check.title": "Vérifie ta clé d’accès",
  "check.explanation":
    "Cette page sert à la commande «\u202fsudo vilicus bootstrap finish\u202f», pendant qu’elle tourne sur le serveur. Ouvre-la dans une fenêtre privée, et utilise la clé d’accès que tu as créée pour Vilicus. Ici, tu ne te connectes pas.",
  "check.use": "Utiliser ma clé d’accès",
  "check.number": "C’est bien la clé d’accès de l’administrateur. Tape maintenant ce nombre sur le serveur\u202f:",
  "check.number.for_whom": "Ne le donne à personne. Ferme ensuite cette fenêtre.",
  "check.known_browser":
    "Ce navigateur connaît déjà Vilicus, donc la vérification ne prouverait rien. Ferme toutes les fenêtres privées, ouvres-en une nouvelle, et va à cette adresse.",
  "check.not_given":
    "Cette fenêtre n’a donné aucune clé d’accès. Tu as annulé, cela a pris trop de temps, ou elle n’a pas la tienne. Essaie encore, ou sur un appareil qui l’a.",
  "check.refused":
    "Ce n’est pas la clé d’accès de l’administrateur. Si c’est bien celle que tu as créée pour ce Vilicus, quelqu’un d’autre a peut-être mis la sienne à sa place\u202f: ne va pas plus loin. Si tu en as pris une autre par erreur, utilise la bonne ici.",
  "replace.open": "Remplacer le code de secours de l’administrateur",
  "replace.title": "Remplacer le code de secours de l’administrateur",
  "replace.explanation": "Fais-le si son papier est perdu, ou si quelqu’un d’autre a pu le lire.",
  "replace.works_until":
    "Le code actuel reste valable jusqu’à ce que le serveur ait fait le suivant. Termine sur le serveur juste après.",
  "replace.server": "Il te faut un terminal sur le serveur, et de quoi écrire sur papier.",
  "replace.hand": "Ta clé d’accès le confirme, et les adultes du foyer sont prévenus.",
  "replace.ask": "Demander un nouveau code",
  "replace.keep": "Garder le code",
  "replace.confirm": "Le serveur fait un autre code de secours de l’administrateur, et celui d’avant cesse alors de marcher.",
  "setup.command.finish": "sudo vilicus bootstrap finish",
  "setup.name_needed": "Donner un nom à Vilicus",
  "setup.name_needed.explanation":
    "Seul ce navigateur peut maintenant configurer Vilicus. Le foyer ouvrira Vilicus à un nom, avec un certificat que les navigateurs acceptent. Une adresse en chiffres ne suffit pas\u202f: il faut un nom pour les clés d’accès.",
  "setup.name": "Nom de ce Vilicus",
  "setup.name.hint": "Un nom entier, comme home.example.org, sans port.",
  "setup.name.understood": "Vilicus sera à l’adresse https://{host:text}",
  "setup.names.which": "Quel nom utiliser\u202f?",
  "setup.names.dns": "Un nom gratuit d’un service de DNS dynamique",
  "setup.names.dns.explanation":
    "Le service te donne un nom sous le sien. Un programme du serveur obtient le certificat et le renouvelle par le DNS (DNS-01), donc rien n’a besoin d’être ouvert sur internet.",
  "setup.names.private": "Un nom de ton réseau privé",
  "setup.names.private.explanation":
    "Un réseau superposé, comme Tailscale, peut donner au serveur un nom et son certificat. Chaque appareil du foyer doit alors rejoindre ce réseau.",
  "setup.names.private.android":
    "Android n’a de place que pour un VPN à la fois. L’application de ce réseau et le tunnel de Vilicus ne peuvent pas fonctionner ensemble.",
  "setup.names.private.listen":
    "Cette version de Vilicus ne répond pas encore sur les adresses de ces réseaux qui commencent par 100.64 à 100.127. Une prochaine le fera, une fois l’interface nommée avec «\u202fvilicus instance listen\u202f».",
  "setup.names.authority": "Un nom à toi, avec ta propre autorité",
  "setup.names.authority.explanation":
    "Tu fabriques toi-même le certificat, pour un nom que le DNS de la maison connaît. Il faut alors installer ton autorité sur chaque téléphone et chaque ordinateur du foyer.",
  "setup.source": "D’où vient le certificat\u202f?",
  "setup.source.files": "De fichiers sur le serveur",
  "setup.source.files.explanation":
    "Tu mets le certificat et sa clé sur le serveur. Aucune clé ne passe par cette page.",
  "setup.source.proxy": "D’un proxy inverse",
  "setup.source.proxy.explanation":
    "C’est ton proxy qui a le certificat. À toi de veiller à ce qu’il n’expire pas\u202f: Vilicus ne le voit pas. Le chiffrement qui résiste aussi à un futur ordinateur quantique s’arrête au proxy, si le proxy le propose.",
  "setup.name.before": "Avant de prendre ce nom",
  "setup.name.keep":
    "Choisis un nom que tu garderas. Les clés d’accès sont liées à un nom\u202f: avec un autre, chacun devrait enregistrer les siennes à nouveau.",
  "setup.name.https":
    "Une fois la configuration terminée, les navigateurs n’ouvrent plus ce nom qu’en HTTPS, sur tous les ports, pendant un an après chaque visite.",
  "setup.name.others":
    "Il doit donc servir à Vilicus seul. Un autre service à ce nom ne s’ouvrirait plus en HTTP simple. Un service en HTTPS, sur un autre port, recevrait les sessions de Vilicus.",
  "setup.name.expiry":
    "Si le certificat expire ou est perdu, les navigateurs bloquent l’accès du foyer jusqu’à ce qu’il y en ait un nouveau, sans moyen de passer outre.",
  "setup.name.use": "Utiliser ce nom",
  "setup.name.another": "Choisir un autre nom",
  "setup.name_in_doubt":
    "Vilicus n’a pas répondu, et l’a peut-être fait quand même. Recharge cette page. Si elle n’existe plus, ouvre Vilicus à son nom.",
  "setup.name_chosen": "Vérifier le nom",
  "setup.name_chosen.explanation":
    "Vilicus prend ce nom dès que ce navigateur l’a joint à cette adresse. Jusque-là, tu peux en choisir un autre.",
  "setup.certificate": "Le certificat",
  "setup.files.explanation": "Sur le serveur, dans le dossier qui contient les deux fichiers\u202f:",
  "setup.files.certificate":
    "Copie le certificat. Son fichier doit aussi contenir ceux qui mènent à son autorité.",
  "setup.files.key": "Copie sa clé.",
  "setup.files.restart": "Fais-les lire à Vilicus.",
  "setup.files.renewal": "Le programme qui renouvelle le certificat doit refaire ces trois étapes à chaque fois.",
  "setup.proxy.ports":
    "Le proxy sert ce nom sur les ports 443 et 8443, et transmet chacun à son propre port de Vilicus.",
  "setup.proxy.host": "Il laisse l’en-tête Host tel que le navigateur l’a envoyé, avec son port.",
  "setup.proxy.closed": "Il reste fermé à internet jusqu’à la fin de la configuration.",
  "setup.proxy.guide":
    "Le README du paquet, dans /usr/share/doc/vilicus, donne les réglages de Vilicus et du proxy.",
  "setup.finding.behind_proxy": "Vilicus attend ton proxy, et ne voit pas son certificat.",
  "setup.finding.ready": "Vilicus a un certificat pour ce nom, valable jusqu’au {until:instant}.",
  "setup.finding.own_authority":
    "Personne d’autre ne se porte garant de son autorité. C’est normal si c’est la tienne\u202f: un appareil accepte le certificat une fois ton autorité installée dessus.",
  "setup.finding.missing": "Vilicus n’a pas encore de certificat.",
  "setup.finding.incomplete": "Il manque un des deux fichiers\u202f: il faut à Vilicus le certificat et sa clé.",
  "setup.finding.unreadable": "Vilicus ne peut pas lire ces fichiers comme un certificat et sa clé, au format PEM.",
  "setup.finding.other_key": "La clé n’est pas celle de ce certificat.",
  "setup.finding.other_name": "Le certificat est pour un autre nom.",
  "setup.finding.expired": "Le certificat a expiré.",
  "setup.finding.not_yet_valid": "Le certificat n’est pas encore valable. Vérifie aussi l’horloge du serveur.",
  "setup.finding.chain_incomplete":
    "Le fichier ne contient que le certificat. Il lui faut aussi celui de l’autorité qui l’a donné, souvent dans un fichier nommé fullchain.pem.",
  "setup.finding.refused":
    "Vilicus ne peut pas utiliser ce certificat. Sur le serveur, «\u202fjournalctl -u vilicus-gateway\u202f» dit pourquoi.",
  "setup.check": "La vérification",
  "setup.check.explanation":
    "Ce navigateur va maintenant joindre Vilicus à son nom. Il n’y arrive que si le nom mène au serveur et s’il accepte le certificat.",
  "setup.check.proxy":
    "Derrière un proxy, cela vérifie le certificat du proxy, et pas le chemin entre le proxy et Vilicus.",
  "setup.check.browser":
    "Prends un navigateur où tu n’as jamais accepté d’avertissement pour ce nom\u202f: il accepterait aussi un mauvais certificat.",
  "setup.check.device":
    "Ouvre aussi https://{host:text} sur un deuxième appareil. Pour l’instant il montre une erreur de Vilicus, et c’est normal. Un avertissement sur le certificat ne l’est pas.",
  "setup.check.run": "Vérifier et prendre ce nom",
  "setup.checking": "Connexion à Vilicus à son nom.",
  "setup.check.not_yet":
    "Vilicus n’est pas encore prêt pour ce nom. Regarde ce qu’il dit du certificat, puis réessaie.",
  "setup.not_reached":
    "Ce navigateur n’a pas joint Vilicus à son nom. Ouvre l’adresse dans un nouvel onglet pour voir pourquoi. S’il t’avertit, il n’accepte pas le certificat. S’il ne trouve rien, le nom ne mène pas au serveur.",
  "setup.address": "https://{host:text}",
  "setup.too_many_tries.at_name":
    "Trop d’essais ont été faits sur cette page. Si ton proxy inverse est ouvert sur internet, ferme-le jusqu’à la fin de la configuration. Attends ensuite une demi-minute, puis réessaie.",
  "setup.named": "Vilicus a son nom",
  "setup.named.explanation":
    "La configuration continue à ce nom, et cette page ne sert plus. Son certificat temporaire n’existe plus.",
  "setup.moved.code": "Sur le serveur, demande un nouveau code de configuration\u202f:",
  "setup.moved.open": "Ouvre ensuite Vilicus à son nom, et tape le code là-bas\u202f:",
  "setup.moved.devices":
    "Si un appareil du foyer t’avertit d’un problème de certificat à cette adresse, ne passe pas outre.",
  "setup.moved.lost":
    "Si plus aucun navigateur n’ouvre cette page, cette commande permet de recommencer avec un autre nom\u202f:",
  "instance.unreachable": "Vilicus ne répond pas",
  "instance.unreachable.explanation":
    "Vérifie que cet appareil est connecté au réseau de la maison et que le serveur est allumé.",
  "instance.unavailable": "Vilicus n’est pas disponible",
  "instance.failed": "Un problème est survenu",
  "instance.asks_again": {
    by: "seconds",
    cases: {
      one: "Nouvel essai automatique après {seconds:number}\u00a0seconde.",
      many: "Nouvel essai automatique après {seconds:number}\u00a0de secondes.",
      other: "Nouvel essai automatique après {seconds:number}\u00a0secondes.",
    },
  },
  "passkey.name.administration": "Administration ({host:text})",
  "passkey.name.member": "Membre - {name:text} ({host:text})",
  "passkey.of_administration": "La clé d’accès que tu as choisie est celle de l’administration. La tienne, comme membre, commence par «\u202fMembre\u202f». Réessaie avec elle.",
  "passkey.of_member": "La clé d’accès que tu as choisie est la tienne comme membre. Celle de l’administration commence par «\u202fAdministration\u202f». Réessaie avec elle.",
  "sign_in.two": "Tu as deux clés d’accès ici. Celle qui commence par «\u202fMembre\u202f» et ton nom est la tienne dans le foyer. Celle qui commence par «\u202fAdministration\u202f» ne sert qu’à administrer Vilicus.",
  "action.administer": "Administrer Vilicus",
  "notice.one_passkey": "Tu n’as qu’une clé d’accès",
  "notice.one_passkey.why":
    "Si tu la perds, ou si Vilicus la refuse parce qu’elle a changé, tu ne peux plus te connecter, et cette version de Vilicus ne sait pas encore te faire revenir. Avec une deuxième, sur un autre appareil, tu continues.",
  "notice.one_passkey.why.administrator":
    "Si tu la perds, ou si Vilicus la refuse parce qu’elle a changé, tu ne peux plus te connecter sans le serveur et le code de ton papier. Avec une deuxième, sur un autre appareil, tu continues.",
  "notice.one_passkey.go": "Ajouter une deuxième clé d’accès",
  "notice.no_destination": "Les alertes ne te parviennent pas",
  "notice.no_destination.why":
    "Depuis plus d’un jour, Vilicus n’a aucun endroit où t’alerter quand aucune page n’est ouverte. Si quelqu’un d’autre utilisait ton compte, tu ne l’apprendrais pas.",
  "notice.no_destination.go": "Choisir où Vilicus t’alerte",
  "profile.title": "Ton compte",
  "profile.trying": "Un instant.",
  "profile.back": "Revenir à ton compte",
  "profile.passkeys": "Tes clés d’accès",
  "profile.passkey.since": "Clé d’accès ajoutée le {when:instant}",
  "profile.passkey.synced": "Le service qui la garde pour toi peut la copier sur tes autres appareils.",
  "profile.passkey.bound": "Elle reste sur l’appareil ou la clé de sécurité où elle a été créée.",
  "profile.passkey.used": "Dernière connexion avec elle le {when:instant}",
  "profile.passkey.unused": "Aucune connexion avec elle jusqu’ici",
  "profile.passkey.remove": "Retirer cette clé d’accès",
  "profile.add": "Ajouter une clé d’accès",
  "profile.add.how":
    "Ton navigateur demande où garder la nouvelle\u202f: choisis un autre appareil ou une clé de sécurité. Ensuite, tu la confirmes avec une clé d’accès que tu as déjà.",
  "profile.add.held": "L’appareil choisi a déjà une clé d’accès à toi. Prends-en un autre.",
  "profile.add.confirm": "Si tu confirmes, qui a la nouvelle clé d’accès se connecte à ta place.",
  "profile.add.confirm.with":
    "Prends une clé d’accès que tu avais avant, pas la nouvelle. Si tu ne confirmes pas, la nouvelle n’ouvre rien, et tu peux l’effacer de ton appareil.",
  "profile.add.done": "Tu peux maintenant te connecter avec la nouvelle clé d’accès.",
  "profile.add.not_done": "La nouvelle clé d’accès n’ouvre rien\u202f: efface-la de l’appareil où elle est.",
  "profile.add.in_doubt":
    "Reviens à ton compte\u202f: si la nouvelle clé d’accès est dans la liste, elle est bonne. Sinon elle n’ouvre rien\u202f: efface-la de l’appareil où elle est.",
  "profile.remove.confirm": "Si tu confirmes, cette clé d’accès ne te connecte plus\u202f:",
  "profile.remove.confirm.sessions":
    "Toutes tes autres sessions prennent alors fin. Ce qui est déverrouillé le reste jusqu’à la fin de sa durée.",
  "profile.remove.confirm.with":
    "Confirme avec une clé d’accès que tu gardes, pas avec celle-ci\u202f: cela montre que tu l’as encore.",
  "profile.remove.done": "Elle n’ouvre plus rien\u202f: efface-la aussi de ton appareil.",
  "profile.remove.not_done": "Cette clé d’accès est toujours bonne. Ne l’efface pas de ton appareil.",
  "profile.remove.in_doubt":
    "Ne l’efface pas encore de ton appareil. Reviens à ton compte\u202f: tant qu’elle est dans la liste, elle est bonne.",
  "profile.devices": {
    by: "devices",
    cases: {
      one: "{devices:number}\u00a0navigateur est associé à ton compte.",
      many: "{devices:number}\u00a0de navigateurs sont associés à ton compte.",
      other: "{devices:number}\u00a0navigateurs sont associés à ton compte.",
    },
  },
  "profile.passphrase": "Elle déverrouille tes données. Si quelqu’un peut la connaître, change-la maintenant.",
  "profile.passphrase.locked": "Pour la changer, déverrouille d’abord tes données, sur la page d’accueil.",
  "profile.passphrase.not_admitted":
    "Tu ne peux pas encore la changer. Ce sera possible quand tu auras ce que le foyer partage\u202f: «\u202fAdultes ajoutés\u202f» dit où ça en est.",
  "profile.passphrase.not_admitted.meanwhile":
    "Si tu crains que quelqu’un la connaisse, demande à un autre adulte de suspendre ton compte sur le serveur. Plus personne ne pourra alors se connecter à ta place, et toi non plus. Tes données restent. Cette version de Vilicus ne sait pas encore mettre fin à une suspension.",
  "profile.destination": "Tes alertes",
  "profile.destination.none": "Il n’y a aucun endroit où Vilicus peut t’alerter.",
  "profile.destination.server": "Vilicus t’alerte par ce serveur\u202f:",
  "profile.destination.failing": "La dernière alerte n’y est pas arrivée.",
  "profile.destination.since": "Depuis le {when:instant}",
  "profile.destination.changed":
    "Les alertes vont maintenant là où le test est arrivé. Si ce n’est pas le même endroit qu’avant, une dernière alerte part vers celui d’avant.",
  "profile.language.everywhere": "Elle change sur tous tes appareils, et pour les alertes aussi.",
  "passphrase.title": "Changer ta phrase secrète",
  "passphrase.known": "Est-ce que quelqu’un d’autre peut connaître celle que tu as maintenant\u202f?",
  "passphrase.known.no": "Non, j’en veux juste une autre",
  "passphrase.known.yes": "Oui, ou je ne sais pas",
  "passphrase.known.choose": "Dis d’abord si quelqu’un d’autre peut la connaître.",
  "passphrase.keys.why": "Une autre phrase secrète ne suffit pas dans ce cas\u202f: Vilicus change aussi ta clé.",
  "passphrase.keys.paper": "Tu reçois un nouveau secret de secours. Prépare de quoi écrire.",
  "passphrase.keys.locks":
    "Tes données sont verrouillées, et toutes tes autres sessions prennent fin. Tu les déverrouilles avec la nouvelle phrase secrète.",
  "passphrase.keys.copies":
    "Qui a une copie du serveur d’avant ouvre toujours ce qu’elle contient, avec la phrase secrète de ce moment-là.",
  "passphrase.current": "La phrase secrète que tu as maintenant",
  "passphrase.next": "La nouvelle",
  "passphrase.chosen": "Nouvelle phrase secrète",
  "passphrase.paper": "Note ton nouveau secret de secours",
  "passphrase.paper.why": "Il remplace celui de ton papier. Rien n’a encore changé.",
  "passphrase.paper.former":
    "Garde le papier d’avant tant que cette page ne dit pas que le changement est fait. Ensuite il n’ouvre plus rien, et tu le détruis.",
  "passphrase.paper.once":
    "Note-le en entier, à la main. Ne le prends pas en photo, ne l’imprime pas et ne l’enregistre pas sur cet appareil. Si tu quittes cette page maintenant, rien ne change, et ce secret ne sert à rien.",
  "passphrase.confirm":
    "Si tu confirmes, la nouvelle phrase secrète déverrouille tes données, et celle d’avant ne le fait plus.",
  "passphrase.confirm.keys":
    "Ta clé change aussi\u202f: le papier que tu viens d’écrire est alors le bon, et celui d’avant n’ouvre plus rien. Garde les deux tant que cette page ne dit pas que c’est fait.",
  "passphrase.confirm.locks": "Tes données sont alors verrouillées, et toutes tes autres sessions prennent fin.",
  "passphrase.done": "Utilise la nouvelle phrase secrète à partir de maintenant.",
  "passphrase.done.keys":
    "Le nouveau papier est le bon. Détruis celui d’avant\u202f: il n’ouvre plus rien. Tes données sont verrouillées\u202f: déverrouille-les sur la page d’accueil, avec la nouvelle phrase secrète.",
  "passphrase.not_done": "Ta phrase secrète est toujours celle d’avant.",
  "passphrase.not_done.keys":
    "Ce changement n’a pas été fait. Raye le papier que tu as écrit pour lui\u202f: il n’ouvre rien. Garde celui que tu avais. Si tes données sont maintenant verrouillées, déverrouille-les avec la phrase secrète que tu avais. Des fichiers abîmés, ou un serveur sans place pour les copier, peuvent en être la cause\u202f: changer la phrase secrète seule ne demande pas de copie.",
  "passphrase.in_doubt":
    "Verrouille tes données et déverrouille-les\u202f: la phrase secrète qui marche est la bonne.",
  "passphrase.in_doubt.keys":
    "Garde les deux papiers. Verrouille tes données et déverrouille-les\u202f: si la nouvelle phrase secrète marche, le nouveau papier est le bon. Si c’est celle d’avant, le papier d’avant est le bon.",
  "passphrase.over":
    "Tes données ont été verrouillées, donc le changement commencé ici n’a pas été fait. Si tu as noté un nouveau secret pour lui, raye-le. Si tu as changé ta phrase secrète dans une autre fenêtre, c’est ce que dit cette fenêtre qui compte.",
  "passphrase.paper.over":
    "Le secret affiché ici ne sert plus à rien\u202f: cela a pris trop de temps, Vilicus a redémarré, ou tu as recommencé dans une autre fenêtre. Raye-le. Rien n’a été changé ici. Recommence.",
  "passphrase.known.no.keys":
    "Ta clé reste la même. Si quelqu’un a quand même une copie du serveur et la phrase secrète que tu as maintenant, il peut ouvrir tes données avec, même ce que tu ajouteras plus tard.",
  "member.unlocked": "Cette version de Vilicus n’a encore rien d’autre à montrer.",
  "member.unlocked.until": "Tes données sont déverrouillées jusqu’au {until:instant}. Si le serveur redémarre, elles se verrouillent plus tôt.",
  "member.no_household": "Tu as tes propres données. Ce que le foyer partage ne t’est pas encore ouvert\u202f: les adultes ont d’abord au moins un jour pour te refuser. «\u202fAdultes ajoutés\u202f» dit où ça en est.",
  "member.locked": "Tes données sont verrouillées",
  "member.locked.explanation": "Ta phrase secrète les déverrouille, pour la durée que tu choisis. D’ici là, personne ne peut les lire ni les modifier, et ce que Vilicus fait pour toi avec elles attend. Les alertes te parviennent quand même.",
  "unlock.how_long": "Déverrouillées pendant",
  "unlock.hours": {
    by: "hours",
    cases: {
      one: "{hours:number}\u00a0heure",
      many: "{hours:number}\u00a0d’heures",
      other: "{hours:number}\u00a0heures",
    },
  },
  "unlock.minutes": {
    by: "minutes",
    cases: {
      one: "{minutes:number}\u00a0minute",
      many: "{minutes:number}\u00a0de minutes",
      other: "{minutes:number}\u00a0minutes",
    },
  },
  "unlock.proposed": "(durée proposée)",
  "unlock.give": "Déverrouiller",
  "unlock.change": "Appliquer cette durée",
  "unlock.trying": "Un instant\u202f: Vilicus vérifie ta phrase secrète.",
  "unlock.in_doubt": "Vilicus n’a pas répondu. Tes données sont peut-être déverrouillées quand même\u202f: recharge cette page pour le voir.",
  "unlock.another": "Choisir une autre durée",
  "unlock.keep": "Ne rien changer",
  "unlock.sign_out": "Quand tu te déconnectes, tes données restent déverrouillées jusqu’à la fin de leur durée, pour que Vilicus continue à travailler pour toi. «\u202fVerrouiller maintenant\u202f» y met fin aussitôt, dans tous tes navigateurs.",
  "window.left.hours": "Tes données restent déverrouillées encore {hours:number}\u00a0h {minutes:number}\u00a0min.",
  "window.left.minutes": "Tes données restent déverrouillées encore {minutes:number}\u00a0min.",
  "window.over": "La durée est passée\u202f: tes données se verrouillent.",
  "window.unknown": "Tes données sont peut-être déverrouillées. Tu peux les verrouiller sans ta clé d’accès.",
  "window.locked_here": "Tu as verrouillé tes données. Si tu les as déverrouillées depuis dans un autre navigateur, cette page ne l’apprendra qu’avec ta clé d’accès.",
  "window.lock": "Verrouiller maintenant",
  "window.in_doubt": "Vilicus n’a pas répondu. Tes données sont peut-être encore déverrouillées\u202f: réessaie.",
  "setup.other_household": "Les fichiers du serveur ne vont pas ensemble",
  "setup.other_household.explanation": "Ils ont les clés d’un foyer que Vilicus ne connaît pas. Cela arrive quand une partie seulement d’une sauvegarde a été remise en place. Rien n’est perdu, et personne ne peut être ajouté pour l’instant. Remets en place tous les fichiers d’une même sauvegarde, puis redémarre Vilicus.",
  "sign_in.unsettled": "Un membre était en cours d’ajout dans ce navigateur, et Vilicus n’a pas encore dit que c’était allé au bout. Si c’est toi qui administres Vilicus, ouvre d’abord l’administration\u202f: elle montre comment continuer. Si elle propose encore d’ajouter le premier membre, jette le papier avec le secret de récupération du membre et supprime la clé d’accès qui commence par «\u202fMembre\u202f»\u202f: ils ne servent à rien. Si elle ne le propose pas, ou si quelqu’un d’autre administre Vilicus, connecte-toi avec l’autre bouton. Si Vilicus y refuse ta clé d’accès, rien n’a été gardé, et il en va de même pour les deux.",
  "sign_in.unsettled_alone": "Vilicus n’a pas dit à ce navigateur que ton ajout était allé au bout. Essaie de te connecter. Si Vilicus refuse ta clé d’accès, rien de ce qui est à toi n’a été gardé. Si quelqu’un vérifie cela avec toi au serveur, dis-lui que ta clé d’accès a été refusée. Ensuite, jette le papier avec le secret de récupération, si tu en as écrit un, et supprime la clé d’accès qui commence par «\u202fMembre\u202f»\u202f: ils ne servent à rien.",
  "enroll.start": "Ajouter le premier membre",
  "enroll.not_now": "Pas maintenant",
  "enroll.begin": "Ajoute le premier membre",
  "enroll.begin.explanation": "Pour l’instant, un compte administre Vilicus, et personne du foyer n’en a un. Si tu es les deux, crée maintenant ton propre compte, dans ce navigateur.",
  "enroll.name": "Le nom sous lequel les autres te connaîtront",
  "enroll.name.hint": "Pas besoin que ce soit ton vrai nom. Qui a le serveur peut le lire.",
  "enroll.language": "Ta langue",
  "enroll.language.french": "Français",
  "enroll.language.english": "English",
  "enroll.before": "Avant de continuer",
  "enroll.before.time": "Il faut une dizaine de minutes. Prépare un stylo, du papier, ton téléphone et un dictionnaire.",
  "enroll.before.ends": {
    by: "idle",
    cases: {
      one: "L’ajout s’arrête de lui-même après {idle:number}\u00a0minute sans étape, et après {whole:number}\u00a0minutes en tout. Rien n’est alors gardé, et tu recommences.",
      many: "L’ajout s’arrête de lui-même après {idle:number}\u00a0de minutes sans étape, et après {whole:number}\u00a0minutes en tout. Rien n’est alors gardé, et tu recommences.",
      other: "L’ajout s’arrête de lui-même après {idle:number}\u00a0minutes sans étape, et après {whole:number}\u00a0minutes en tout. Rien n’est alors gardé, et tu recommences.",
    },
  },
  "enroll.before.two": "Tu crées une deuxième clé d’accès. Elle commence par «\u202fMembre\u202f» et ce nom, celle que tu as déjà commence par «\u202fAdministration\u202f».",
  "enroll.before.administration": "La session de l’administration se ferme. Tu peux la rouvrir depuis la page de connexion.",
  "enroll.ask": "Continuer",
  "enroll.confirm.name": "Voici le premier membre du foyer\u202f:",
  "enroll.confirm.language": "Vilicus lui parle dans cette langue\u202f: {language:text}.",
  "enroll.confirm.for_good": "Une fois que c’est terminé, il y a un foyer, et on ne peut pas revenir en arrière.",
  "enroll.confirm.which": "C’est pourquoi Vilicus te redemande ta clé d’accès\u202f: prends celle qui commence par «\u202fAdministration\u202f». Celle du nouveau membre vient juste après.",
  "enroll.confirm.back": "Changer le nom ou la langue",
  "enroll.confirmed": "Maintenant, la clé d’accès du nouveau membre",
  "enroll.confirmed.explanation": "Tu as confirmé pour l’administration. La clé d’accès que ton navigateur crée ensuite est nouvelle\u202f: elle commence par «\u202fMembre\u202f» et son nom, et sert à le connecter.",
  "enroll.make": "Créer la clé d’accès de ce membre",
  "enroll.leave": "Ne plus ajouter ce membre",
  "enroll.leave.explanation": "Rien n’est enregistré avant la dernière étape. Si tu arrêtes, recommence comme tu as commencé, depuis l’administration ou avec un nouveau jeton du serveur, et supprime la nouvelle clé d’accès de ton appareil.",
  "enroll_host.title": "Rejoindre le foyer",
  "enroll_host.explanation":
    "Cette page sert à la personne qui rejoint le foyer, avec un jeton du serveur. Si ce n’est pas toi, ferme-la.",
  "enroll_host.command": "sudo vilicus member add",
  "enroll_host.step.code": "Là-bas, un adulte du foyer tape sa propre phrase secrète. Il n’y a encore aucun membre\u202f? Alors la commande est «\u202fsudo vilicus member enroll-first\u202f», et c’est le code de secours de l’administrateur qu’on y tape. Ni la phrase secrète ni le code ne se tapent jamais sur cette page.",
  "enroll_host.step.token": "Le serveur montre alors un jeton d’inscription. C’est ce jeton que tu tapes ici.",
  "enroll_host.token": "Jeton d’inscription",
  "enroll_host.token.mistyped":
    "Ce n’est pas un jeton d’inscription\u202f: un caractère est faux, manque ou est en trop. Compare-le avec celui que montre le serveur.",
  "enroll_host.token.refused":
    "Vilicus n’attend pas ce jeton. La commande sur le serveur t’en donne un.",
  "enroll_host.token.expired":
    "Ce jeton n’est plus valable. Relance la commande sur le serveur\u202f: elle t’en donne un nouveau.",
  "enroll_host.token.used":
    "Ce jeton a déjà servi, et chacun ne sert qu’une fois. Arrête la commande sur le serveur et relance-la\u202f: elle t’en donne un nouveau. Si quelqu’un d’autre a utilisé celui-ci, cela lui ferme aussi la porte.",
  "enroll_host.taken":
    "Un membre se connecte avec ce navigateur, et un navigateur ne sert qu’à un seul membre. Prends un autre navigateur ou ton propre appareil\u202f: le jeton est toujours valable.",
  "enroll_host.ended":
    "Ce navigateur ne peut plus créer la clé d’accès\u202f: le temps est écoulé, sa dernière réponse s’est perdue, ou on y a mis fin sur le serveur. Si tu as créé une clé d’accès qui commence par «\u202fMembre\u202f», supprime-la. La commande sur le serveur te donne un nouveau jeton.",
  "enroll_host.other_name":
    "Le serveur a nommé quelqu’un d’autre depuis. Le nom ci-dessus est celui qui compte maintenant. Si c’est le tien, appuie encore sur le bouton. Sinon, ferme cette page.",
  "enroll_host.not_due":
    "Vilicus n’attend pas de nouveau membre pour l’instant. Sur le serveur, «\u202fsudo vilicus status\u202f» dit où on en est.",
  "enroll_host.passkey": "Crée ta clé d’accès, {name:text}",
  "enroll_host.passkey.self":
    "Ce compte devient le tien, et celui de personne d’autre. Si le nom ci-dessus n’est pas le tien, ferme cette page. La personne au serveur te donne le jeton, et ne fait rien ici à ta place.",
  "enroll_host.passkey.browser": "Prends le navigateur avec lequel tu ouvriras Vilicus, et pas une fenêtre privée.",
  "enroll_host.passkey.unsettled":
    "Quelqu’un a déjà commencé à rejoindre le foyer dans ce navigateur, et Vilicus n’a pas dit ici que c’était allé au bout. Si ce n’était pas toi et que cette personne est maintenant membre, arrête-toi là et prends un autre navigateur ou ton propre appareil\u202f: ta clé d’accès prendrait la place de ce qui la connecte ici.",
  "enroll_host.time_over":
    "Le temps devrait être écoulé. Si rien n’a été terminé dans un autre onglet, la personne qui t’ajoute recommence sur le serveur.",
  "enroll_host.make": "Créer ma clé d’accès",
  "reenroll.title": "Revenir avec ta phrase secrète",
  "reenroll.explanation": "Cette page sert à un membre du foyer qui a perdu toutes ses clés d’accès et connaît encore sa phrase secrète, avec un jeton du serveur. Si ce n’est pas toi, ferme-la.",
  "reenroll.never_first": "Cette page te demande aussi ta phrase secrète, mais seulement après le jeton. Si une page la demande en premier, ferme cette page-là.",
  "reenroll.paired_already": "Un membre se connecte déjà avec ce navigateur. Si c’est toi, continue ici. Si c’est quelqu’un d’autre, prends un autre navigateur ou ton propre appareil.",
  "reenroll.command": "sudo vilicus member reenroll",
  "reenroll.step.passphrase": "Là-bas, tape ton nom puis, quand elle est demandée, ta phrase secrète. Celle de quelqu’un d’autre ne marche pas pour toi.",
  "reenroll.step.token": "Le serveur montre alors un jeton. C’est ce jeton que tu tapes ici.",
  "reenroll.token": "Jeton",
  "reenroll.token.mistyped": "Ce n’est pas un tel jeton\u202f: un caractère est faux, manque ou est en trop. Compare-le avec celui que montre le serveur.",
  "reenroll.token.refused": "Vilicus n’attend pas ce jeton. Sur le serveur, «\u202fsudo vilicus member reenroll\u202f» t’en donne un.",
  "reenroll.token.expired": "Ce jeton n’est plus valable. Sur le serveur, «\u202fsudo vilicus member reenroll\u202f» t’en donne un nouveau.",
  "reenroll.token.used": "Ce jeton a déjà servi, et chacun ne sert qu’une fois. Sur le serveur, «\u202fsudo vilicus member reenroll\u202f» t’en donne un nouveau. Si quelqu’un d’autre a utilisé celui-ci, cela lui ferme aussi la porte.",
  "reenroll.ended": "Cela ne continue pas ici\u202f: le temps est écoulé, ta phrase secrète a été changée, ou on y a mis fin sur le serveur. Rien n’a été changé ici à ton compte. Si tu as créé une nouvelle clé d’accès, supprime-la de ton appareil. «\u202fsudo vilicus member reenroll\u202f» sur le serveur te donne un nouveau jeton.",
  "reenroll.time_over": "Le temps devrait être écoulé. Si rien n’a été terminé dans un autre onglet, recommence sur le serveur.",
  "reenroll.passphrase": "Ta phrase secrète, {name:text}",
  "reenroll.passphrase.explanation": "Si le nom ci-dessus n’est pas le tien, ferme cette page. Ta phrase secrète montre que c’est bien toi qui as le jeton. Elle ne déverrouille rien ici.",
  "reenroll.passphrase.wrong": "Ce n’est pas ta phrase secrète. Regarde ce que tu tapes. L’essai suivant doit attendre\u202f: une seconde d’abord, puis plus longtemps à chaque fois. Après quelques erreurs, tu recommences sur le serveur.",
  "reenroll.passphrase.tries_used": "La phrase secrète était fausse trop souvent. Rien n’a été changé à ton compte. «\u202fsudo vilicus member reenroll\u202f» sur le serveur te donne un nouveau jeton.",
  "reenroll.passkey": "Crée ta nouvelle clé d’accès, {name:text}",
  "reenroll.passkey.again": "Ce navigateur n’a plus la clé qui va avec la clé d’accès que tu as créée. Crées-en une autre. Une fois tout terminé, supprime de ton appareil celle dont tu n’as pas besoin.",
  "reenroll.passkey.elsewhere": "Tes anciennes clés d’accès et tes anciens navigateurs marchent comme avant jusqu’à la dernière étape. Tu y choisis lesquels restent.",
  "reenroll.passkey.browser": "Prends le navigateur avec lequel tu ouvriras Vilicus, et pas une fenêtre privée.",
  "reenroll.passkey.make": "Créer ma nouvelle clé d’accès",
  "reenroll.passkey.held": "L’appareil choisi a une clé d’accès à toi que Vilicus connaît. Si tu peux encore t’en servir, il ne t’en faut pas de nouvelle\u202f: arrête-toi là, et associe ce navigateur avec «\u202fsudo vilicus device pair\u202f» sur le serveur. Sinon, choisis un autre appareil ou une clé de sécurité.",
  "reenroll.passkey.other_member": "Un autre membre se connecte avec ce navigateur, et un navigateur ne sert qu’à un seul membre. Aucune clé d’accès n’a été créée. Prends un autre navigateur ou ton propre appareil\u202f: «\u202fsudo vilicus member reenroll\u202f» sur le serveur te donne un nouveau jeton.",
  "reenroll.destination": "Où vont tes alertes",
  "reenroll.destination.explanation": "C’est là que Vilicus t’alerte quand aucune page n’est ouverte, aussi de ce que tu fais ici. Il vérifie donc d’abord qu’un test t’y arrive.",
  "reenroll.there.nothing": "Le téléphone est peut-être perdu, ou son serveur de notifications ne répond pas. Reviens en arrière pour réessayer ou choisir un autre endroit. Sans un endroit où tu es joignable, tu ne peux pas terminer ici.",
  "reenroll.keep": "Ce qui reste de ce que tu avais",
  "reenroll.keep.explanation": "Ne coche que ce que tu as encore et à quoi tu te fies. Tout ce que tu ne coches pas cesse de marcher quand tu termines.",
  "reenroll.keep.this": "Ce navigateur t’était déjà associé. Il reçoit une nouvelle clé, et l’ancienne cesse de marcher.",
  "reenroll.keep.nothing": "Il ne reste rien de ce que tu avais.",
  "reenroll.keep.sessions": "Tes sessions se terminent partout, même là où tu gardes la clé d’accès ou le navigateur, et tes données sont verrouillées. Chaque adulte du foyer en est averti.",
  "reenroll.keep.changed": "Ce que tu avais a changé entre-temps. Regarde de nouveau la liste, et refais ton choix.",
  "reenroll.trying": "Un instant\u202f: Vilicus enregistre tout cela.",
  "reenroll.finish": "Terminer",
  "reenroll.done": "Ta nouvelle clé d’accès est enregistrée",
  "reenroll.done.explanation": "Regarde maintenant le serveur\u202f: il reste une étape, et personne ne se connecte ici avant qu’il le dise. Connecte-toi alors avec ta nouvelle clé d’accès.",
  "reenroll.done.former": "Si ton appareil propose encore une clé d’accès que tu n’as pas gardée, supprime-la sur lui.",
  "reenroll.done.sign_in": "Aller à la connexion",
  "reenroll.done.not_kept": "La clé d’accès est bonne, mais ce navigateur n’a pas gardé sa clé. Sur le serveur, continue et tape «\u202fno\u202f» quand il demande si tu es connecté. Autorise ensuite ce site à enregistrer des données, puis associe ce navigateur là-bas avec «\u202fsudo vilicus device pair\u202f».",
  "pair.title": "Associer ce navigateur",
  "pair.explanation":
    "Cette page sert à un membre du foyer qui veut utiliser Vilicus dans ce navigateur aussi. Il faut quelqu’un devant le serveur. Si ce n’est pas toi, ferme-la.",
  "pair.never_here": "Ne tape jamais ta phrase secrète sur cette page. Tu ne la tapes que sur le serveur. Cette page demande le code que le serveur montre ensuite.",
  "pair.keeps":
    "Prends le navigateur que tu veux garder, et pas de fenêtre privée\u202f: une fenêtre privée oublie sa clé quand tu la fermes.",
  "pair.paired_already":
    "Ce navigateur est déjà associé à un membre. Si tu l’associes à quelqu’un d’autre, ce membre ne pourra plus s’y connecter. Deux membres qui partagent un ordinateur ont chacun leur profil de navigateur.",
  "pair.passkey": "D’abord, ta clé d’accès",
  "pair.passkey.needed": "Un navigateur associé ne laisse entrer personne sans clé d’accès. Vérifie que tu peux utiliser la tienne ici\u202f:",
  "pair.passkey.synchronised":
    "Si tes clés d’accès te suivent grâce à un compte ou à un gestionnaire de mots de passe, connecte-toi d’abord à lui sur cet appareil. Si ce n’est pas possible ici, utilise le téléphone qui a ta clé d’accès.",
  "pair.passkey.phone":
    "Si ta clé d’accès est sur un téléphone, garde ce téléphone avec toi, même si tu es ici sur un nouveau téléphone, et active le Bluetooth sur les deux. Quand le navigateur demande la clé d’accès, choisis d’utiliser un autre téléphone, et scanne le code affiché. Si ce navigateur ne le propose pas, prends-en un autre.",
  "pair.passkey.security_key": "Si elle est sur une clé de sécurité, garde-la avec toi\u202f: tu la branches ici, ou tu la poses contre le téléphone.",
  "pair.passkey.elsewhere":
    "Si ta seule clé d’accès est sur un autre ordinateur et n’en sort pas, tu ne pourras pas te connecter ici. Arrête-toi là. Ouvre d’abord Vilicus sur cet ordinateur, et ajoute une autre clé d’accès sous «\u202fTon compte\u202f», sur ton téléphone ou sur une clé de sécurité.",
  "pair.steps": "Ensuite, sur le serveur",
  "pair.command": "sudo vilicus device pair",
  "pair.step.passphrase": "Là-bas, tape ton nom puis, quand elle est demandée, ta phrase secrète. Celle de quelqu’un d’autre ne marche pas pour toi.",
  "pair.step.code": "Le serveur montre alors un code d’association pendant {minutes:number}\u00a0minutes. C’est ce code que tu tapes ici.",
  "pair.code": "Code d’association",
  "pair.code.hint": "Seul le serveur donne ce code. Vilicus n’en envoie aucun par message, et personne ne t’appelle pour t’en donner un.",
  "pair.code.mistyped": "Ce n’est pas un code d’association. Compare-le avec celui que montre le serveur.",
  "pair.code.refused":
    "Vilicus n’accepte pas ce code\u202f: il est périmé, il a servi, ou un chiffre est faux. Après quelques codes faux, le bon ne vaut plus rien non plus. «\u202fsudo vilicus device pair\u202f» en donne un nouveau.",
  "pair.too_many_tries":
    "Trop d’essais sont venus de l’adresse de cet appareil. Attends une demi-minute, puis réessaie, avec un nouveau code si celui-ci est périmé.",
  "pair.in_doubt": "Vilicus n’a pas répondu. Réessaie une fois avec le même code.",
  "pair.give": "Continuer",
  "pair.trying": "Création de la clé de ce navigateur.",
  "pair.number": "Tape ce nombre sur le serveur",
  "pair.number.words": "{number:text}",
  "pair.number.refused":
    "Si le serveur refuse ce nombre, tape «\u202fstop\u202f» là-bas et recommence avec un nouveau code\u202f: les quatre derniers chiffres ont peut-être été mal tapés ici. S’il refuse le nombre d’un code bien tapé, ou n’en a demandé aucun, ne va pas plus loin. Quelqu’un est peut-être entre ce navigateur et Vilicus.",
  "pair.number.waiting": "Garde cette page ouverte. Elle continue d’elle-même une fois le nombre tapé. Regarde alors le serveur\u202f: il reste une étape.",
  "pair.over":
    "Ce navigateur n’a pas été associé\u202f: le temps est passé, la commande a été arrêtée, ou le nombre n’était pas le bon. Recommence sur le serveur.",
  "pair.not_kept":
    "Vilicus a associé ce navigateur, mais le navigateur n’a pas gardé sa clé, qui ne sert donc à rien. Sur le serveur, continue et tape «\u202fno\u202f» quand il demande si tu es connecté\u202f: ce navigateur est alors retiré. Autorise ce site à enregistrer des données, puis recommence.",
  "enroll.time_left": {
    by: "minutes",
    cases: {
      one: "Il reste {minutes:number}\u00a0minute pour toutes les étapes.",
      many: "Il reste {minutes:number}\u00a0de minutes pour toutes les étapes.",
      other: "Il reste {minutes:number}\u00a0minutes pour toutes les étapes.",
    },
  },
  "enroll.time_over": "Le temps devrait être écoulé. Recharge cette page\u202f: elle dit où tu en es.",
  "enroll.too_late": "Le temps a manqué, et rien n’a été gardé. La personne qui t’ajoute recommence sur le serveur.",
  "enroll.elsewhere": "Cette inscription ne continue pas ici. Recharge cette page\u202f: elle dit où tu en es.",
  "enroll.in_doubt": "Vilicus n’a pas répondu. Recharge cette page\u202f: elle dit comment continuer.",
  "enroll.passphrase": "Choisis ta phrase secrète",
  "enroll.passphrase.explanation": "Elle déverrouille tes données. Ta clé d’accès te connecte, et la phrase secrète ouvre ce qui est à toi\u202f: il te faut les deux.",
  "enroll.passphrase.method": "Laisse le hasard choisir\u202f: ouvre un dictionnaire cinq fois sans regarder et prends un mot à chaque fois. Ce qu’on invente soi-même est plus facile à deviner qu’il n’y paraît.",
  "enroll.passphrase.own": "Prends-en une que tu n’utilises nulle part ailleurs.",
  "enroll.passphrase.browser": "Si le navigateur propose de la retenir, refuse\u202f: elle serait rangée à côté de ta clé d’accès.",
  "enroll.passphrase.nobody": "Personne ne peut te la redonner, pas même qui administre Vilicus.",
  "enroll.passphrase.field": "Phrase secrète",
  "enroll.passphrase.again": "La même, encore une fois",
  "enroll.passphrase.differ": "Les deux ne sont pas identiques. Relis ce que tu as tapé.",
  "enroll.passphrase.see": "Montrer ce que je tape",
  "enroll.passphrase.hide": "Cacher ce que je tape",
  "enroll.passphrase.give": "Prendre cette phrase secrète",
  "enroll.secret": "Note ton secret de secours",
  "enroll.secret.explanation": "Il ouvre tes données si tu oublies ta phrase secrète. Sans l’un ni l’autre, tes données sont perdues pour de bon.",
  "enroll.papers.new": "Ce papier",
  "enroll.papers.new.head": "En haut, écris\u202f:",
  "enroll.papers.new.title": "Vilicus - secours - {name:text}",
  "enroll.papers.new.opens": "Il n’est qu’à toi. Qui l’a peut ouvrir tes données et, une fois que tu y as accès, celles du foyer\u202f: ne le montre à personne, pas même à qui administre Vilicus.",
  "enroll.papers.new.place": "Garde-le à la maison, avec tes papiers à toi, et jamais avec le secret de sauvegarde.",
  "enroll.papers.before": "Les papiers de la configuration",
  "enroll.papers.before.explanation": "Si c’est toi qui as configuré Vilicus, tu en as deux autres. Regarde la première lettre du code, et écris en haut ce qui manque\u202f:",
  "enroll.papers.backup.title": "Vilicus - sauvegardes",
  "enroll.papers.backup": "commence par K. Il ouvre les sauvegardes si le serveur est perdu. Sa place est hors de chez toi.",
  "enroll.papers.admin.title": "Vilicus - administration",
  "enroll.papers.admin": "commence par A. Il rend l’administration, et n’ouvre les données de personne. Garde-le chez toi, mais pas à côté du serveur.",
  "enroll.secret.show": "Montrer mon secret de secours",
  "enroll.secret.once": "Note-le en entier, à la main. Ne le prends pas en photo, ne l’imprime pas et ne l’enregistre pas sur cet appareil. Si tu quittes cette page maintenant, Vilicus fait un autre secret, et celui-ci ne sert plus à rien.",
  "enroll.secret.type": "Tape ces groupes depuis le papier qui commence par R",
  "enroll.secret.in_doubt": "Vilicus n’a pas répondu. Recharge cette page. Si elle propose à nouveau de montrer un secret de secours, celui de ton papier ne sert plus à rien\u202f: recommence avec un nouveau.",
  "enroll.destination": "Choisis où Vilicus t’alerte",
  "enroll.destination.explanation": "C’est la dernière étape. Vilicus t’y alerte comme membre, par exemple quand quelqu’un ajoute une clé d’accès à ton compte. Ces alertes sont à part de celles de l’administration.",
  "alerts.server.offered": "Le serveur de l’administration",
  "alerts.server.offered.explanation": "C’est {host:text}. Tu t’y abonnes à un sujet à toi.",
  "alerts.home.by_administrator": "Vilicus ne joint que les serveurs nommés par l’administration. Si le tien n’en est pas, prends-en un autre.",
  "session.signed_out": "Aucune session ouverte",
  "session.signed_out.explanation": "Connecte-toi avec ta clé d’accès pour Vilicus.",
  "session.signed_in": "Ta session est ouverte",
  "session.signed_in.explanation": "Cette version de Vilicus n’a encore rien d’autre à montrer.",
  "session.proof_every": {
    by: "minutes",
    cases: {
      one: "Vilicus te redemande ta clé d’accès toutes les {minutes:number}\u00a0minute.",
      many: "Vilicus te redemande ta clé d’accès tous les {minutes:number}\u00a0de minutes.",
      other: "Vilicus te redemande ta clé d’accès toutes les {minutes:number}\u00a0minutes.",
    },
  },
  "session.proof_every.hours": {
    by: "hours",
    cases: {
      one: "Vilicus te redemande ta clé d’accès toutes les {hours:number}\u00a0heure.",
      many: "Vilicus te redemande ta clé d’accès toutes les {hours:number}\u00a0d’heures.",
      other: "Vilicus te redemande ta clé d’accès toutes les {hours:number}\u00a0heures.",
    },
  },
  "session.unproven": "C’est toujours toi\u202f?",
  "session.unproven.explanation":
    "Vilicus te redemande ta clé d’accès de temps en temps, pour que personne ne continue à ta place.",
  "session.lost": "Il faut te reconnecter",
  "device.not_paired": "Vilicus ne connaît pas ce navigateur",
  "device.not_paired.explanation":
    "Vilicus ne s’ouvre que dans un navigateur associé. Si tu en as associé un, utilise-le dans sa fenêtre habituelle, pas en navigation privée. Si ses données ont été effacées, il faut l’associer de nouveau. Cela se fait sur le serveur, avec la commande «\u202fsudo vilicus device pair\u202f» et la phrase secrète du membre. Rien d’autre ne donne de code d’association.",
  "device.no_storage": "Ce navigateur ne garde rien pour Vilicus",
  "device.no_storage.explanation":
    "Vilicus doit garder une clé dans ce navigateur. Autorise ce site à enregistrer des données dans les réglages du navigateur, puis recharge la page.",
  "device.busy": "Vilicus attend un autre onglet",
  "device.busy.explanation":
    "Un autre onglet de Vilicus attend encore une réponse dans ce navigateur. Ferme les onglets dont tu n’as pas besoin, puis réessaie.",
  "device.other_session": "Un autre onglet a continué",
  "device.other_session.explanation": "Entre-temps, Vilicus a servi dans un autre onglet de ce navigateur. Rien n’a été changé d’ici. Continue dans cet onglet, ou recharge cette page.",
  "device.too_old": "Ce navigateur est trop ancien pour Vilicus",
  "device.too_old.explanation": "Mets ce navigateur à jour, ou utilises-en un autre qui est associé à Vilicus.",
  "sign_in.failed": "La connexion n’a pas abouti",
  "passkey.asking": "Suis les indications de ton appareil.",
  "passkey.not_given":
    "Ton appareil n’a pas donné de clé d’accès. Tu as annulé, cela a pris trop de temps, ou il n’a pas de clé d’accès pour Vilicus.",
  "passkey.other_address":
    "Les clés d’accès ne fonctionnent pas à cette adresse. Utilise celle que t’a donnée la personne qui a installé Vilicus.",
  "passkey.none": "Ce navigateur ne gère pas les clés d’accès. Utilise un navigateur à jour.",
  "confirm.waiting": "Confirme avec ta clé d’accès",
  "confirm.waiting.explanation": "Rien n’est fait tant que tu n’as pas confirmé.",
  "confirm.unreadable": "Vilicus ne peut pas montrer cette action",
  "confirm.unreadable.explanation":
    "Cette page ne sait pas dire ce qu’il y a à confirmer, donc rien n’a été fait. Recharge la page et recommence.",
  "confirm.done": "C’est fait",
  "confirm.done.explanation": "Tu as confirmé, et Vilicus l’a fait.",
  "confirm.not_done": "Cela n’a pas été fait",
  "confirm.in_doubt": "Vérifie si c’est fait",
  "action.sign_in": "Se connecter avec une clé d’accès",
  "action.sign_out": "Se déconnecter",
  "action.prove": "Continuer avec une clé d’accès",
  "action.confirm": "Confirmer avec une clé d’accès",
  "action.show_again": "Afficher de nouveau",
  "action.next": "Afficher l’action suivante",
  "members.title": "Membres du foyer",
  "members.explanation": "Tu vois qui fait partie du foyer et où en est chaque compte. L’administration n’a aucune clé de leurs données.",
  "members.none": "Aucun membre pour l’instant.",
  "members.unlocked": "Données déverrouillées",
  "members.locked": "Données verrouillées",
  "members.active": "Compte actif",
  "members.waiting": "Personne ajoutée, pas encore admise dans le foyer",
  "members.suspended": "Compte suspendu\u202f: personne ne peut s’y connecter",
  "devices.title": "Tes navigateurs et appareils",
  "devices.explanation": "Tu peux utiliser Vilicus sur chacun d’eux. Retire celui que tu ne connais pas, que tu n’as plus ou que tu donnes.",
  "devices.this": "Le navigateur que tu utilises",
  "devices.paired": "Associé le {when:instant}.",
  "devices.signed_in_at": "Dernière connexion le {when:instant}.",
  "devices.unused": "Personne ne s’y est connecté depuis qu’il est associé.",
  "devices.signed_in": "Quelqu’un y est connecté en ce moment.",
  "devices.remove": "Retirer",
  "devices.confirm": "Retirer celui-ci\u202f?",
  "devices.confirm.this":
    "C’est le navigateur que tu utilises. Ta session s’y termine aussitôt, et il n’ouvre plus Vilicus. Chaque adulte du foyer en est averti.",
  "devices.confirm.other":
    "Toute session s’y termine aussitôt, et il n’ouvre plus Vilicus. Chaque adulte du foyer en est averti.",
  "devices.confirm.again":
    "Pour y utiliser Vilicus de nouveau, il faut l’associer sur le serveur, avec la commande «\u202fsudo vilicus device pair\u202f» et ta phrase secrète.",
  "devices.confirm.last":
    "C’est le seul que tu as. Ensuite, tu ne peux plus te connecter nulle part, jusqu’à ce que tu associes un navigateur sur le serveur, avec la commande «\u202fsudo vilicus device pair\u202f» et ta phrase secrète.",
  "devices.confirm.stays": "Tes clés d’accès ne sont pas retirées avec lui. Ce qui est déverrouillé le reste jusqu’à la fin de sa durée, ou jusqu’à ce que tu le verrouilles. Ce qu’un assistant est en train de faire pour toi s’arrête.",
  "devices.confirm.remove": "Le retirer",
  "devices.confirm.keep": "Le garder",
  "devices.removed": "Il est retiré.",
  "devices.gone": "Il était déjà retiré.",
  "devices.in_doubt": "Vilicus n’a pas répondu. Ce qui n’est plus dans la liste est retiré.",
  "private.title": "Serveurs du réseau de la maison",
  "private.explanation":
    "Vilicus ne joint rien sur ton propre réseau, sauf les serveurs que tu nommes ici. Il en faut un si tes notifications passent par un serveur à la maison.",
  "private.none": "Aucun serveur nommé pour l’instant.",
  "private.since": "Nommé le {when:instant}.",
  "private.host": "Nom du serveur",
  "private.host.hint": "Un nom comme push.home.arpa, pas une adresse. Vilicus demande à ton réseau où il se trouve.",
  "private.port": "Numéro de port",
  "private.port.hint": "443 pour la plupart des serveurs. L’adresse du serveur le dit si c’est un autre.",
  "private.port.is": "Numéro de port\u202f: {port:text}",
  "private.range": "Plage d’adresses",
  "private.range.hint":
    "L’adresse du serveur suivie de /32, comme 192.168.1.20/32. Si cette adresse change de temps en temps, la plus petite plage où elle reste, comme 192.168.1.0/24. Si le nom mène ailleurs, Vilicus ne se connecte pas.",
  "private.name_it": "Nommer ce serveur",
  "private.remove": "Retirer ce serveur",
  "private.back": "Revenir à la liste",
  "private.confirm.name":
    "Vilicus pourra joindre ce serveur, à une adresse de cette plage et sur ce port seulement. L’assistant et les plugins ne le pourront pas.",
  "private.confirm.remove":
    "Vilicus ne joindra plus ce serveur. Les notifications qui passent par lui n’arrivent plus, sauf chez ceux qui ont une seconde destination.",
  "private.confirm.replaces":
    "Ce serveur est déjà dans ta liste. La nouvelle plage remplace celle qu’il a maintenant, pour tous ceux dont les notifications passent par lui\u202f:",
  "private.confirm.told":
    "Chaque adulte du foyer est prévenu. Tant qu’il n’y en a pas, tu es la seule personne prévenue, et les premiers l’apprennent en arrivant. Le journal d’audit le garde.",
  "stop.open": "Arrêter tous les assistants",
  "stop.question": "Arrêter tous les assistants et les plugins\u202f?",
  "stop.what": "Ils s’arrêtent tout de suite, pour tout le foyer. Ce que chacun a déverrouillé se verrouille, et sera à déverrouiller de nouveau. Chaque adulte est prévenu que c’est toi.",
  "stop.back": "Un adulte pourra les laisser agir à nouveau, avec sa clé d’accès. Ce qu’ils étaient en train de faire ne reprendra pas. Ce qu’ils ont déjà envoyé ou modifié reste tel quel.",
  "stop.now": "Les arrêter maintenant",
  "stop.keep": "Ne pas les arrêter",
  "stop.title": "Tous les assistants et les plugins sont arrêtés",
  "stop.done": "Plus rien n’agit tout seul pour le foyer, tant qu’un adulte ne l’autorise pas à nouveau. Ce qui était déverrouillé est verrouillé.",
  "stop.asking": "Vilicus reçoit la demande de les arrêter. Ce n’est pas fait tant que cette page ne le dit pas.",
  "stop.in_doubt": "Vilicus n’a pas confirmé que c’est fait. Les assistants tournent peut-être encore\u202f: réessaie. Cela ne fait aucun mal, même s’ils sont déjà arrêtés.",
  "stop.at_server": "Si cela ne suffit pas, cette commande les arrête sur le serveur\u202f:",
  "stop.command": "sudo vilicus killswitch",
  "stopped.explanation": "Rien n’agit tout seul pour le foyer, tant qu’un adulte ne l’autorise pas à nouveau.",
  "stopped.since": "Ils ont été arrêtés le {when:instant}.",
  "stopped.people": "Toi, tu peux continuer à utiliser Vilicus.",
  "stopped.not_kept": "Le serveur ne confirme pas l’avoir enregistré. S’il ne l’a pas fait, personne n’a été prévenu, et les assistants pourront agir à nouveau quand Vilicus redémarrera. Essaie encore une fois, c’est sans risque\u202f:",
  "stopped.again": "Les arrêter encore une fois",
  "stopped.before": "Avant de les laisser agir à nouveau, cherche pourquoi ils ont été arrêtés.",
  "stopped.who": "L’alerte dit qui l’a fait.",
  "stopped.resume": "Les laisser agir à nouveau",
  "stopped.not_yours": "Un adulte du foyer peut les laisser agir à nouveau, sur son propre appareil.",
  "stopped.not_yours.admin": "Tu ne peux pas les laisser agir à nouveau, ni ici ni sur le serveur. Un adulte du foyer le fait sur son propre appareil.",
  "stopped.confirm": "Si tu confirmes, les assistants et les plugins de tout le foyer pourront agir à nouveau.",
  "stopped.confirm.anew": "Ce qu’ils étaient en train de faire ne reprendra pas. Chacun recommence à neuf quand on en a besoin.",
  "stopped.confirm.told": "Chaque adulte sera prévenu que c’est toi. Le journal d’audit le garde.",
  "stopped.resumed": "Les assistants et les plugins peuvent agir à nouveau. Chaque adulte est prévenu que c’est toi.",
  "stopped.still": "Tous les assistants et les plugins sont toujours arrêtés.",
  "stopped.in_doubt": "Reviens en arrière\u202f: cette page dit alors s’ils sont arrêtés.",
  "clock.title": "L’horloge du serveur est à vérifier",
  "clock.cause.clock_jump": "L’horloge du serveur a fait un saut. Elle a pu être réglée, toute seule ou à la main.",
  "clock.cause.clock_jump.ahead":
    "L’horloge du serveur a fait un saut en avant. Le serveur a pu être en veille entre-temps, ou son horloge a pu être réglée, toute seule ou à la main.",
  "clock.cause.clock_behind":
    "Au démarrage de Vilicus, l’horloge du serveur était en retard sur la dernière heure qu’il avait vue.",
  "clock.cause.delay_disagreement": "L’horloge du serveur et le temps compté par Vilicus ne concordent pas.",
  "clock.before": "Avant, elle indiquait le {when:instant}.",
  "clock.before.last": "Avant, Vilicus l’avait vue indiquer le {when:instant} pour la dernière fois.",
  "clock.after": "Ensuite, elle indiquait le {when:instant}.",
  "clock.restored": "Elle a été remise depuis, à une minute près.",
  "clock.not_measured": "On ne sait pas de combien elle a bougé\u202f: Vilicus n’a pas tourné pendant tout ce temps.",
  "clock.minutes": {
    by: "minutes",
    cases: {
      one: "Cela fait environ {minutes:number}\u00a0minute.",
      many: "Cela fait environ {minutes:number}\u00a0de minutes.",
      other: "Cela fait environ {minutes:number}\u00a0minutes.",
    },
  },
  "clock.hours": {
    by: "hours",
    cases: {
      one: "Cela fait environ {hours:number}\u00a0heure.",
      many: "Cela fait environ {hours:number}\u00a0d’heures.",
      other: "Cela fait environ {hours:number}\u00a0heures.",
    },
  },
  "clock.days": {
    by: "days",
    cases: {
      one: "Cela fait environ {days:number}\u00a0jour.",
      many: "Cela fait environ {days:number}\u00a0de jours.",
      other: "Cela fait environ {days:number}\u00a0jours.",
    },
  },
  "clock.held": "Tant qu’un adulte n’a pas regardé, ceci est en pause\u202f:",
  "clock.held.none":
    "Aucun délai n’attend pour l’instant. Un délai qui commencerait ne se terminerait pas avant qu’un adulte ait regardé l’horloge.",
  "clock.held.adult_veto": "Le délai pendant lequel les adultes peuvent refuser un autre adulte",
  "clock.held.recovery_wait": "L’attente avant la récupération d’un compte",
  "clock.held.other": "Un autre délai qui protège le foyer",
  "clock.own":
    "L’un d’eux concerne une chose que tu as demandée. Chaque adulte saura que c’est toi qui as vérifié l’horloge.",
  "clock.now": "Le serveur indique maintenant le {when:instant}.",
  "clock.here": "Cet appareil indique le {when:instant}.",
  "clock.differ":
    "Il y a plus d’une minute d’écart\u202f: l’une des deux heures est fausse. Ne confirme pas avant de savoir laquelle.",
  "clock.compare":
    "Compare l’heure du serveur avec une montre ou un téléphone à l’heure. Si elle est fausse, fais-la d’abord régler par la personne qui s’occupe du serveur.",
  "clock.check": "L’heure du serveur est juste",
  "clock.not_yours":
    "Tu ne peux pas le confirmer toi-même. Montre-le à un autre adulte, ou à la personne qui s’occupe du serveur.",
  "clock.not_yours.admin":
    "Tu ne peux pas le confirmer ici. Demande à un adulte du foyer de le faire sur son propre appareil. Ou fais-le sur le serveur, une fois son horloge à l’heure, avec cette commande\u202f:",
  "clock.command": "sudo vilicus clock acknowledge",
  "clock.confirm":
    "Au moment de la demande, l’horloge du serveur indiquait le {when:instant}. Tu confirmes que c’était juste.",
  "clock.confirm.goes_on":
    "Les délais reprennent alors. Aucun ne raccourcit\u202f: chacun prend toujours tout son temps. Si l’horloge est corrigée plus tard, la question te sera posée à nouveau.",
  "clock.confirm.own": "L’un de ces délais concerne une chose que tu as demandée. Chaque adulte en est prévenu.",
  "clock.confirm.told": "Chaque adulte est prévenu que c’est toi. Le journal d’audit le garde.",
  "additions.title": "Adultes ajoutés",
  "additions.explanation":
    "Un adulte ajouté reçoit ce que le foyer partage au bout d’un jour au moins, quand un autre adulte déverrouille. D’ici là, chaque adulte peut refuser cette personne.",
  "additions.none": "Personne n’attend.",
  "additions.notice": "Une personne a été ajoutée comme adulte et attend",
  "additions.notice.look": "Voir cet ajout, et refuser cette personne si besoin",
  "additions.yours": "Ton ajout à ce foyer est en attente\u202f: tu n’as pas encore ce qu’il partage",
  "additions.by": "Répond de cette personne",
  "additions.by_you":
    "Tu réponds de cette personne\u202f: l’ajout a été fait sur le serveur avec ta phrase secrète, ou tu l’as repris à ton compte. Si ce n’était pas toi, annule-le maintenant et change ta phrase secrète.",
  "additions.since": "Inscription le {when:instant}.",
  "additions.delay": "Un refus est possible au moins jusqu’au {until:instant}.",
  "additions.unreached":
    "Les notifications d’un adulte n’arrivent pas, donc il reste plus de temps pour refuser\u202f: jusqu’à ce qu’elles arrivent, et en principe au plus tard jusqu’au {until:instant}.",
  "additions.adult_suspended":
    "Un adulte est suspendu et ne peut pas refuser, donc il reste plus de temps\u202f: en principe jusqu’au {until:instant}, ou jusqu’à la fin de cette suspension.",
  "additions.delay.yours":
    "Un adulte peut te refuser pendant un certain temps, en principe au plus tard jusqu’au {until:instant}. Ensuite, tu reçois ce partage quand un autre adulte déverrouille.",
  "additions.suspended":
    "Cette personne est suspendue et ne reçoit rien. Si elle ne doit pas revenir, refuse-la\u202f: c’est définitif.",
  "additions.orphaned":
    "Depuis une suspension, aucun adulte ne répond de cette personne. Elle ne reçoit rien tant qu’un adulte ne reprend pas cet ajout à son compte.",
  "additions.orphaned.yours":
    "Aucun adulte ne répond de toi pour le moment. Demande à un adulte de reprendre ton ajout à son compte dans Vilicus.",
  "additions.unchecked":
    "Le délai est passé, mais personne n’a confirmé sur le serveur que c’est bien la personne nommée. Elle ne reçoit rien avant.",
  "additions.unchecked.yours":
    "Le délai est passé, mais personne n’a confirmé sur le serveur que c’est bien toi. Demande à la personne qui a fait ton ajout.",
  "additions.not_checked": "Personne n’a encore confirmé sur le serveur que c’est bien la personne nommée.",
  "additions.due":
    "Le délai est passé\u202f: cette personne reçoit ce que le foyer partage dès qu’un adulte déverrouille, mais pas tant que tout est arrêté. D’ici là, un refus reste possible.",
  "additions.due.yours":
    "Le délai est passé\u202f: tu reçois ce que le foyer partage quand un autre adulte déverrouille, mais pas tant que tout est arrêté. Si tes données sont alors déverrouillées, verrouille-les puis déverrouille-les.",
  "additions.refuse": "Refuser cette personne",
  "additions.take_back": "Annuler cet ajout",
  "additions.confirm": "Tu refuses cette personne, qui a été ajoutée au foyer\u202f:",
  "additions.confirm.own": "Tu annules l’ajout de cette personne\u202f:",
  "additions.take_over": "Reprendre cet ajout à mon compte",
  "additions.confirm.over": "Tu réponds désormais de cette personne\u202f:",
  "additions.confirm.over.next":
    "Chaque adulte a de nouveau 24\u00a0heures au moins pour la refuser. Ensuite, elle reçoit ce que le foyer partage, une fois son identité confirmée sur le serveur et quand un adulte déverrouille. Ne confirme que si tu sais qui c’est.",
  "additions.confirm.lost":
    "Sa session se ferme tout de suite et elle ne peut plus se connecter. Ce qu’elle a enregistré depuis son inscription est perdu pour de bon. Elle n’a jamais rien eu du foyer.",
  "additions.confirm.keys": "Ses clés sont effacées du serveur la prochaine fois qu’un adulte déverrouille.",
  "additions.confirm.told": "Chaque adulte apprend que c’est toi. Le journal d’audit le garde.",
  "additions.refused.done": "Sa session est fermée et elle ne peut plus se connecter. Elle ne reçoit rien du foyer.",
  "additions.refused.not_done":
    "Cette personne n’a pas été refusée. Reviens à la liste pour voir si elle attend encore. Sinon, et si personne d’autre ne l’a refusée, elle a maintenant ce que le foyer partage\u202f: fais-la suspendre sur le serveur avec «\u202fsudo vilicus member suspend\u202f».",
  "additions.refused.in_doubt":
    "On ne sait pas encore si cette personne a été refusée. Reviens à la liste pour voir si elle attend encore. Sinon, et si aucune alerte ne dit qu’elle a été refusée, elle a maintenant ce que le foyer partage\u202f: fais-la suspendre sur le serveur avec «\u202fsudo vilicus member suspend\u202f».",
  "additions.taken_over.done": "Tu réponds maintenant de cette personne, et le délai pour la refuser a recommencé.",
  "additions.taken_over.not_done":
    "Tu n’as pas repris cet ajout à ton compte. Reviens à la liste pour voir où il en est.",
  "additions.taken_over.in_doubt":
    "On ne sait pas encore si c’est fait. Reviens à la liste pour voir si cette personne attend encore, et où en est l’ajout.",
  "audit.title": "Ce que le journal d’audit dit de toi",
  "audit.explanation": "Vilicus note ce qui est fait avec lui, que ce soit fait ou refusé. Tu vois ici ce que tu as fait, ce qui a été fait pour toi ou en ton nom, et ce qui concerne toute l’instance. Ce qui concerne un autre membre n’est pas montré, ni ce que les autres ont fait dans les données du foyer, ni ce que Vilicus ne peut rattacher à personne.",
  "audit.locked": "Cela fait partie de tes données, qui sont verrouillées. Déverrouille-les sur la page d’accueil, puis reviens.",
  "audit.reading": "Vilicus lit le journal d’audit.",
  "audit.none": "Il n’y a rien sur toi dans le journal d’audit.",
  "audit.none_yet": "Rien sur toi dans la partie que Vilicus a lue. Il y a une partie plus ancienne.",
  "audit.earlier": "Voir ce qui précède",
  "audit.latest": "Relire la fin du journal",
  "audit.at": "Le {when:instant}",
  "audit.by": "Par\u202f: {who:text}",
  "audit.by.you": "Toi",
  "audit.by.at_host": "Quelqu’un sur le serveur, avec une phrase secrète tapée comme étant la tienne",
  "audit.by.itself": "Vilicus lui-même",
  "audit.by.administrator": "L’administrateur d’alors",
  "audit.by.somebody_else": "Quelqu’un d’autre qui a un compte",
  "audit.tier.0": "Cela ne fait que lire.",
  "audit.tier.1": "Cela peut être annulé.",
  "audit.tier.2": "Cela ne peut pas être annulé, ou touche quelqu’un à l’extérieur.",
  "audit.tier.H": "Seule une personne peut le faire, jamais un assistant.",
  "audit.done": "Fait",
  "audit.refused": "Refusé. Rien n’a été fait. Raison\u202f:",
  "audit.failed": "Échec. Raison\u202f:",
  "audit.unknown": "Vilicus ne sait pas si cela a été fait.",
  "audit.action.unknown": "Une action qui porte ce nom\u202f:",
  "audit.range": "Dans cette plage d’adresses\u202f:",
  "audit.parameters": "Empreinte des détails",
  "audit.parameters.explanation": "Le journal ne dit pas ce qui a été tapé ou choisi. Il en garde cette empreinte, dont on ne peut pas retrouver les détails sans une clé que seul Vilicus possède.",
  "audit.head.title": "L’empreinte de tout le journal",
  "audit.head.explanation": "Chaque ligne du journal est liée à la précédente, et cette empreinte les représente toutes, jusqu’à la dernière. Elle change à chaque nouvelle ligne, même avec celles que tu ne vois pas. La noter ne sert donc à rien\u202f: une empreinte plus récente est différente, et comparer les deux ne prouve rien.",
  "audit.head.information": "Elle est là pour information seulement. Tu n’as rien à en faire, et cette page ne vérifie pas le journal\u202f: Vilicus le fait tout seul, régulièrement.",
  "audit.sink.title": "Une copie ailleurs",
  "audit.sink.absent": "Aucun autre serveur ne garde une copie de la fin du journal. Si quelqu’un qui a la main sur ce serveur réécrivait le journal, cela pourrait passer inaperçu.",
  "audit.sink.not_yet": "Un autre serveur doit garder une copie de la fin du journal. Il n’a encore rien gardé.",
  "audit.sink.takes": "Un autre serveur garde une copie de la fin du journal. La dernière date du {when:instant}.",
  "audit.sink.takes_nothing": "Un autre serveur doit garder une copie de la fin du journal, mais il ne garde plus rien depuis le {when:instant}. L’administrateur peut s’en occuper.",
  "audit.by.Member": "Quelqu’un que Vilicus ne connaît pas",
  "audit.by.Cli": "Une commande sur le serveur",
  "audit.by.AiTask": "Un assistant",
  "audit.by.Plugin": "Une extension",
  "audit.by.Event": "Vilicus lui-même",
  "audit.by.Rule": "Une règle de la maison",
  "audit.by.Display": "Un écran du foyer",
  "audit.by.Adapter": "Un lien vers un appareil",
  "audit.by.Playbook": "Une procédure préparée",
  "audit.did.member.unlock": "Déverrouiller les données d’un membre",
  "audit.did.member.unlock_from_host": "Déverrouiller les données d’un membre sur le serveur",
  "audit.did.member.extend_unlock": "Changer jusqu’à quand les données restent déverrouillées",
  "audit.did.member.extend_unlock_from_host": "Changer sur le serveur jusqu’à quand les données restent déverrouillées",
  "audit.did.member.unlock_at_host": "Demander sur le serveur à déverrouiller les données d’un membre",
  "audit.did.member.find": "Chercher un membre par son nom",
  "audit.did.member.list": "Lister les membres",
  "audit.did.member.may_add_adult": "Demander si un adulte peut être ajouté",
  "audit.did.member.add_adult": "Commencer l’ajout d’un adulte",
  "audit.did.member.authorize_addition": "Autoriser l’ajout d’un adulte",
  "audit.did.member.cancel_addition": "Arrêter l’ajout d’un adulte",
  "audit.did.member.refuse_addition": "Refuser un adulte ajouté",
  "audit.did.member.take_over_addition": "Reprendre l’ajout d’un adulte à son compte",
  "audit.did.member.admitted": "Recevoir ce que le foyer partage",
  "audit.did.member.may_refuse_adult": "Demander qui peut être refusé",
  "audit.did.member.refuse_adult": "Commencer à refuser un adulte",
  "audit.did.member.authorize_refusal": "Autoriser le refus d’un adulte",
  "audit.did.member.sign_added_out": "Déconnecter l’adulte ajouté",
  "audit.did.member.added_signed_in": "Vérifier que l’adulte ajouté s’est connecté",
  "audit.did.member.lock": "Verrouiller les données d’un membre",
  "audit.did.member.suspend": "Suspendre un membre",
  "audit.did.member.unlock_ended": "Reverrouiller les données, car le temps était écoulé ou Vilicus devait le faire",
  "audit.did.member.recover": "Retrouver l’accès avec le secret de secours",
  "audit.did.member.login": "Se connecter",
  "audit.did.member.logout": "Se déconnecter",
  "audit.did.member.step_up": "Confirmer une action avec une clé d’accès",
  "audit.did.member.add_passkey": "Ajouter une clé d’accès",
  "audit.did.member.remove_passkey": "Retirer une clé d’accès",
  "audit.did.member.change_passphrase": "Changer la phrase secrète",
  "audit.did.member.destination": "Régler où un membre reçoit ses alertes",
  "audit.did.member.change_destination": "Demander à changer où un membre reçoit ses alertes",
  "audit.did.member.use_session": "Utiliser une session",
  "audit.did.member.prove_session": "Montrer avec une clé d’accès qui est là",
  "audit.did.member.enroll": "Ajouter un membre",
  "audit.did.member.enroll_from_host": "Ajouter le premier membre depuis le serveur",
  "audit.did.member.may_enroll_first": "Demander si le premier membre peut être ajouté",
  "audit.did.member.enroll_first": "Faire ajouter le premier membre",
  "audit.did.member.sign_first_out": "Déconnecter le premier membre",
  "audit.did.member.first_signed_in": "Demander si le premier membre s’est connecté",
  "audit.did.member.open_enrollment": "Commencer à ajouter un membre",
  "audit.did.member.add_device": "Ajouter un navigateur ou un appareil",
  "audit.did.member.open_pairing": "Apporter un code d’association dans un navigateur",
  "audit.did.member.add_device_from_host": "Associer un navigateur depuis le serveur",
  "audit.did.member.remove_device": "Retirer un navigateur ou un appareil",
  "audit.did.member.authorize_reenrollment": "Demander sur le serveur un jeton pour revenir",
  "audit.did.member.open_reenrollment": "Apporter le jeton pour revenir",
  "audit.did.member.reenroll": "Revenir avec une nouvelle clé d’accès",
  "audit.did.member.begin_reenrollment": "Donner un jeton à un membre qui a perdu toutes ses clés d’accès",
  "audit.did.member.reenrollment": "Regarder où en est un membre qui revient",
  "audit.did.member.end_reenrollment": "Mettre fin au retour d’un membre",
  "audit.did.device.pair": "Demander sur le serveur un code pour associer un navigateur",
  "audit.did.device.confirm_pairing": "Associer le navigateur qui a apporté le code",
  "audit.did.device.end_pairing": "Mettre fin à l’association d’un navigateur",
  "audit.did.device.to_check": "Chercher un navigateur associé qui n’est pas encore vérifié",
  "audit.did.device.sign_paired_out": "Déconnecter le navigateur associé",
  "audit.did.device.paired_signed_in": "Vérifier que le membre s’est connecté sur le navigateur associé",
  "audit.did.device.remove_paired": "Retirer le navigateur associé",
  "audit.did.bootstrap.open": "Ouvrir la configuration avec son code",
  "audit.did.bootstrap.name": "Choisir un nom pour l’instance",
  "audit.did.bootstrap.token": "Faire un code de configuration",
  "audit.did.bootstrap.restart": "Recommencer la configuration",
  "audit.did.bootstrap.finish": "Terminer la configuration sur le serveur",
  "audit.did.administrator.create": "Créer l’administrateur",
  "audit.did.administrator.open_recovery": "Ouvrir le retour de l’administrateur",
  "audit.did.administrator.recover": "Demander le retour de l’administrateur",
  "audit.did.administrator.recovered": "Le retour de l’administrateur",
  "audit.did.administrator.check_passkey": "Vérifier la clé d’accès de l’administrateur",
  "audit.did.administrator.code": "Montrer le code de secours de l’administrateur",
  "audit.did.administrator.code_kept": "Vérifier que le code de secours est bien noté",
  "audit.did.administrator.pass_over_check": "Continuer alors que la clé d’accès n’a pas pu être vérifiée",
  "audit.did.administrator.check_refused": "Dire que la clé d’accès n’est pas celle de l’administrateur",
  "audit.did.administrator.signed_in": "Demander si l’administrateur s’est connecté",
  "audit.did.administrator.pass_over_sign_in": "Continuer alors que l’administrateur n’a pas pu se connecter",
  "audit.did.administrator.destination": "Régler où l’administrateur reçoit ses alertes",
  "audit.did.administrator.change_destination": "Changer où l’administrateur reçoit ses alertes",
  "audit.did.administrator.replace_code": "Remplacer le code de secours de l’administrateur",
  "audit.did.administrator.enroll_member": "Autoriser un nouveau membre",
  "audit.did.backup.secret": "Faire le secret de sauvegarde",
  "audit.did.instance.create": "Créer l’instance",
  "audit.did.instance.name": "Donner son nom à l’instance",
  "audit.did.instance.status": "Demander comment va Vilicus",
  "audit.did.instance.set_audit_sink": "Mettre en place le puits d’audit distant",
  "audit.did.instance.remove_audit_sink": "Retirer le puits d’audit distant",
  "audit.did.instance.name_private_destination": "Désigner un serveur de la maison que Vilicus peut joindre",
  "audit.did.instance.remove_private_destination": "Retirer un serveur de la maison de la liste",
  "audit.did.instance.listen": "Changer où Vilicus est joignable",
  "audit.did.host.acknowledge_swap": "Accepter un swap qui n’est pas chiffré",
  "audit.did.clock.acknowledge_jump": "Confirmer l’heure du serveur",
  "audit.did.clock.acknowledge": "Confirmer l’heure depuis le serveur",
  "audit.did.kill_switch.trigger": "Arrêter tous les assistants et les plugins",
  "audit.did.kill_switch.resume": "Laisser les assistants et les plugins agir à nouveau",
  "audit.did.clock.state": "Demander l’état de l’horloge",
  "audit.did.audit.verify": "Vérifier le journal d’audit",
  "audit.did.audit.loss": "Demander si le journal d’audit a perdu des lignes",
  "audit.did.audit.acknowledge": "Prendre acte d’une perte dans le journal d’audit",
  "audit.did.audit.open_sink_records": "Lire la copie du puits d’audit",
  "audit.did.audit.compare_sink": "Comparer le journal d’audit avec la copie du puits",
  "audit.did.notification.send": "Une notification a été retenue, car il y en avait trop",
  "audit.did.socket.connect": "Se connecter au cœur de Vilicus",
  "audit.did.egress.connect": "Se connecter à un serveur extérieur",
  "audit.did.tool.list": "Demander quels outils existent",
  "audit.did.tool.call": "Utiliser un outil",
  "audit.did.tool.request": "Demander quelque chose que Vilicus n’a pas compris",
  "audit.did.plugin.state": "Utiliser ce qu’un plugin garde pour lui",
  "audit.did.events.replay": "Redonner un événement à un module",
  "sink.title": "Une copie de la fin du journal d’audit",
  "sink.explanation":
    "Quelqu’un qui a la main sur ce serveur pourrait écrire un autre journal d’audit. Un serveur ailleurs, le puits d’audit distant, reçoit la fin du journal tous les quarts d’heure, pour qu’un tel changement se voie après coup. Installe-le sur une machine que personne ne peut atteindre depuis celle-ci.",
  "sink.learns":
    "Qui s’en occupe apprend l’adresse d’où vient ta connexion, quand Vilicus tourne et quand il est sauvegardé. Ni ce que contient le journal, ni quand il se passe quelque chose.",
  "sink.key":
    "Seul ce Vilicus peut lire cette copie, avec ses clés. Vilicus ne fait pas encore de sauvegarde\u202f: si tu perds ce serveur, elle ne vaut plus rien.",
  "sink.none":
    "Il n’y en a pas encore\u202f: un journal réécrit par quelqu’un qui a la main sur ce serveur passerait inaperçu.",
  "sink.now": "Le puits actuel",
  "sink.since": "En place depuis le {when:instant}.",
  "sink.taken": "Il a dit avoir gardé un envoi pour la dernière fois le {when:instant}.",
  "sink.taken.none": "Il n’a encore gardé aucun envoi.",
  "sink.failing": "Il ne garde plus rien depuis le {when:instant}. Vilicus continue d’essayer.",
  "sink.url": "Adresse du puits",
  "sink.url.hint":
    "Elle commence par https:// et finit par un long chemin difficile à deviner. Si le serveur est à la maison, nomme-le d’abord parmi les serveurs du réseau de la maison.",
  "sink.set": "Envoyer là-bas",
  "sink.remove": "Retirer ce puits",
  "sink.back": "Revenir",
  "sink.confirm.set": "Vilicus enverra la fin de son journal d’audit à cette adresse, tous les quarts d’heure\u202f:",
  "sink.confirm.replaces": "S’il y a déjà un puits, il ne reçoit plus rien. Garde la copie qu’il a.",
  "sink.confirm.remove":
    "Plus rien n’est envoyé à ce serveur. Un changement du journal d’audit par quelqu’un qui a la main sur le serveur de Vilicus ne pourra plus se voir. Garde la copie qu’il a\u202f:",
  "alerts.list.title": "Alertes",
  "alerts.list.explanation":
    "Ce que Vilicus a à te dire, le plus récent en premier. Tu le vois ici, que tes données soient verrouillées ou non.",
  "alerts.list.seen_means":
    "Marquer une alerte comme vue ne vaut que pour toi. Ça ne change rien à ce dont elle parle, et ne règle rien.",
  "alerts.list.none": "Il n’y a aucune alerte pour toi.",
  "alerts.list.asking": "En attente de tes alertes.",
  "alerts.list.failed": "Tes alertes n’ont pas pu être lues. Il y en a peut-être que tu ne vois pas ici.",
  "alerts.list.old": "Ce qui suit n’est peut-être plus à jour.",
  "alerts.mark": "Marquer comme vue",
  "alerts.mark_all": "Marquer comme vues toutes celles d’ici",
  "alerts.seen": "Vue",
  "alerts.new": "Nouvelle",
  "alerts.security": "Sécurité",
  "alerts.raised": "Le {when:instant}",
  "alerts.raised.first": "Pour la première fois le {when:instant}",
  "alerts.over": "Terminé depuis le {when:instant}",
  "alerts.times": {
    by: "times",
    cases: {
      one: "C’est arrivé {times:number}\u00a0fois.",
      many: "C’est arrivé {times:number}\u00a0de fois.",
      other: "C’est arrivé {times:number}\u00a0fois.",
    },
  },
  "alerts.left_out": {
    by: "all",
    cases: {
      one: "{all:number}\u00a0autre alerte que tu n’as pas vue ne tient pas ici. Marque comme vues celles que tu as lues, et elle viendra.",
      many: "{all:number}\u00a0d’autres alertes que tu n’as pas vues ne tiennent pas ici. Marque comme vues celles que tu as lues, et elles viendront.",
      other: "{all:number}\u00a0autres alertes que tu n’as pas vues ne tiennent pas ici. Marque comme vues celles que tu as lues, et elles viendront.",
    },
  },
  "alerts.left_out.security": {
    by: "security",
    cases: {
      one: "{security:number}\u00a0d’entre elles concerne la sécurité.",
      many: "{security:number}\u00a0d’entre elles concernent la sécurité.",
      other: "{security:number}\u00a0d’entre elles concernent la sécurité.",
    },
  },
  "alerts.left_out.seen": {
    by: "seen",
    cases: {
      one: "{seen:number}\u00a0alerte plus ancienne que tu as vue n’est pas montrée.",
      many: "{seen:number}\u00a0d’alertes plus anciennes que tu as vues ne sont pas montrées.",
      other: "{seen:number}\u00a0alertes plus anciennes que tu as vues ne sont pas montrées.",
    },
  },
  "alerts.unseen": {
    by: "all",
    cases: {
      one: "{all:number}\u00a0nouvelle alerte",
      many: "{all:number}\u00a0de nouvelles alertes",
      other: "{all:number}\u00a0nouvelles alertes",
    },
  },
  "alerts.unseen.security": {
    by: "all",
    cases: {
      one: "{all:number}\u00a0nouvelle alerte, sur la sécurité",
      many: "{all:number}\u00a0de nouvelles alertes, dont une au moins sur la sécurité",
      other: "{all:number}\u00a0nouvelles alertes, dont une au moins sur la sécurité",
    },
  },
  "alerts.unread": "Alertes, pas encore lues",
  "alerts.show_new": {
    by: "all",
    cases: {
      one: "Afficher {all:number}\u00a0alerte arrivée entre-temps",
      many: "Afficher {all:number}\u00a0d’alertes arrivées entre-temps",
      other: "Afficher {all:number}\u00a0alertes arrivées entre-temps",
    },
  },
  "alerts.waiting":
    "Ton entrée dans le foyer n’est pas encore confirmée, donc cette page ne montre que ce qui te concerne. Une notification peut arriver pour autre chose, que tu ne peux pas voir.",
  "alerts.own": "Ton compte en ce moment",
  "alerts.own.explanation":
    "S’il y en a plus que tu n’en connais, quelqu’un d’autre a peut-être un accès à ton compte.",
  "alerts.passkeys": {
    by: "count",
    cases: {
      one: "{count:number}\u00a0clé d’accès",
      many: "{count:number}\u00a0de clés d’accès",
      other: "{count:number}\u00a0clés d’accès",
    },
  },
  "alerts.devices": {
    by: "count",
    cases: {
      one: "{count:number}\u00a0navigateur associé",
      many: "{count:number}\u00a0de navigateurs associés",
      other: "{count:number}\u00a0navigateurs associés",
    },
  },
  "alerts.unknown": "Vilicus a une alerte que cette page ne connaît pas",
  "alerts.unknown.do": "La page est plus ancienne que le serveur. Recharge-la pour lire l’alerte.",
  "alert.field.member": "Membre",
  "alert.field.by": "Qui l’a fait",
  "alert.field.in_name_of": "Par quelqu’un sur le serveur, avec une phrase secrète tapée comme étant celle de",
  "alert.field.kept_passkeys": "Clés d’accès gardées, qui n’ouvrent plus rien\u202f: {count:number}",
  "alert.field.unpaired_devices": "Navigateurs qui ne sont plus associés\u202f: {count:number}",
  "alert.field.revoked_passkeys": "Clés d’accès qui ne marchent plus\u202f: {count:number}",
  "alert.field.revoked_devices": "Navigateurs qui ne sont plus associés, ou ont une nouvelle clé\u202f: {count:number}",
  "alert.field.passkeys_then": "Clés d’accès à ce moment-là\u202f: {count:number}",
  "alert.field.devices_then": "Navigateurs associés à ce moment-là, avec le nouveau\u202f: {count:number}",
  "alert.field.paired_then": "Navigateurs associés à ce moment-là\u202f: {count:number}",
  "alert.field.account": "Le compte de",
  "alert.field.not_as_asked": "Ce n’est pas ce qui avait été demandé.",
  "alert.field.public": "Avec une adresse qu’on peut joindre depuis internet.",
  "alert.field.not_public": "Sans adresse qu’on puisse joindre depuis internet.",
  "alert.field.overlay": "Aussi par un réseau superposé, comme Tailscale.",
  "alert.field.not_added": "Qui devait être ajouté",
  "alert.field.added": "Qui a été ajouté",
  "alert.field.refused": "Qui a été refusé",
  "alert.field.answered_by": "Qui répondait de cette personne",
  "alert.field.answered": "C’est l’adulte qui répondait de cette personne.",
  "alert.field.stuck_consumer": "Ce qui ne se termine pas",
  "alert.field.recipient": "Les notifications de",
  "alert.field.server": "Serveur, sous le nom tapé par l’administration",
  "alert.field.range": "Adresses qu’il peut avoir",
  "alert.field.replaced": "Jusque-là",
  "alert.field.module": "Partie de Vilicus",
  "alert.field.partition": "Les données de",
  "alert.field.consumer": "Ce qui ne l’a pas reçu",
  "alert.field.dead_letter": "Numéro de l’événement",
  "alert.field.socket": "Entrée du serveur",
  "alert.field.asked_at": "Demandé le {when:instant}",
  "alert.field.at": "Fait le {when:instant}",
  "alert.field.ends_at": "Il se termine le {when:instant}",
  "alert.field.available": "Libre\u202f: {size:number}\u00a0Mo",
  "alert.field.required": "Nécessaire\u202f: {size:number}\u00a0Mo",
  "alert.field.entries_before": "Entrées avant\u202f: {count:number}",
  "alert.field.entries_now": "Entrées maintenant\u202f: {count:number}",
  "alert.field.logs": "Journaux remplacés\u202f: {count:number}",
  "alert.field.passkeys": "Clés d’accès lors de l’ajout\u202f: {count:number}",
  "alert.field.devices": "Navigateurs associés lors de l’ajout\u202f: {count:number}",
  "alert.field.from_host": "L’ajout a commencé sur le serveur.",
  "alert.field.not_from_host": "L’ajout a commencé dans l’administration, dans un navigateur.",
  "alert.field.is_own": "L’un des délais concerne une chose que cette personne a demandée.",
  "alert.field.has_sink": "Le puits d’audit distant est sur ce serveur, et ne reçoit plus rien non plus.",
  "alert.who.named": "Sous le nom choisi par cette personne\u202f:",
  "alert.who.gone": "Quelqu’un qui n’est pas membre en ce moment",
  "alert.who.administrator": "L’administration",
  "alert.whose.household": "Tout le foyer",
  "alert.whose.home": "La maison",
  "alert.cause.clock_jump": "L’horloge du serveur a fait un saut.",
  "alert.cause.clock_behind": "L’horloge du serveur était en retard.",
  "alert.cause.delay_disagreement": "L’horloge du serveur et le temps que Vilicus a compté ne concordent pas.",
  "alert.change.passkey_added": "Une clé d’accès a été ajoutée.",
  "alert.change.passkey_removed": "Une clé d’accès a été retirée.",
  "alert.change.device_removed": "Un navigateur a été retiré, et n’ouvre plus Vilicus.",
  "alert.change.passphrase": "Les mots qui ouvrent les données ont été changés.",
  "alert.change.passphrase_and_keys":
    "Les mots qui ouvrent les données, les clés et le papier de secours ont été changés, car quelqu’un d’autre les connaissait peut-être.",
  "alert.change.destination": "Les alertes vont ailleurs.",
  "alert.adults.member_key_refused": "Les clés d’un membre n’ont pas passé une vérification",
  "alert.adults.member_key_refused.do":
    "Vilicus ne lui a pas donné accès aux données du foyer. Ce qui est gardé de ses clés a été changé ou abîmé. Demande à la personne qui s’occupe du serveur ce que dit le journal du serveur.",
  "alert.adults.wrappers_refused": "Le fichier des clés du foyer a été modifié",
  "alert.adults.wrappers_refused.do":
    "Ce n’est pas Vilicus qui a écrit ce qu’il contient, et il l’a refusé. Demande à la personne qui s’occupe du serveur qui a touché aux fichiers, et si une sauvegarde peut être remise.",
  "alert.adults.security_delays_suspended": "L’horloge du serveur n’est pas fiable",
  "alert.adults.security_delays_suspended.do":
    "Les délais qui protègent le foyer sont arrêtés jusqu’à ce que quelqu’un ait vérifié l’horloge. Tant que c’est le cas, un cadre en haut de chaque page permet à un adulte de le faire. Marquer cette alerte comme vue ne le fait pas.",
  "alert.adults.suspension_acknowledged": "Quelqu’un a confirmé l’horloge du serveur",
  "alert.adults.suspension_acknowledged.do":
    "Les délais qui protègent le foyer reprennent, chacun pour le temps qui lui reste. Si l’horloge était fausse à ce moment-là, dis-le aux autres et fais-la régler.",
  "alert.adults.wrappers_missing": "Le fichier des clés du foyer a disparu",
  "alert.adults.wrappers_missing.do":
    "Personne ne peut déverrouiller ses données tant qu’il n’est pas remis. Demande à la personne qui s’occupe du serveur de le remettre depuis une sauvegarde.",
  "alert.adults.passkey_counter": "Une clé d’accès a peut-être été copiée",
  "alert.adults.passkey_counter.do":
    "Vilicus l’a refusée, car son compteur n’a pas avancé. Si c’est la tienne, ne t’en sers plus\u202f: ajoutes-en une autre dans «\u202fTon compte\u202f», retires-y celle-ci, et préviens la personne qui s’occupe du serveur.",
  "alert.adults.wrappers_unchecked": "Vilicus n’a pas pu savoir si les clés du foyer étaient à jour",
  "alert.adults.wrappers_unchecked.do":
    "Il venait d’avoir un nouveau fichier à lui\u202f: un ancien fichier de clés serait passé inaperçu jusqu’ici. Demande à la personne qui s’occupe du serveur si elle a remis quelque chose.",
  "alert.adults.wrapper_write_missing": "Le dernier changement des clés du foyer manque",
  "alert.adults.wrapper_write_missing.do":
    "Vilicus s’est arrêté juste avant de l’écrire, ou quelqu’un a remis un ancien fichier. Demande à la personne qui s’occupe du serveur lequel des deux s’est passé.",
  "alert.adults.core_db_behind": "Vilicus tourne avec une ancienne copie de son propre fichier",
  "alert.adults.core_db_behind.do":
    "Les délais et les alertes qu’il contient sont ceux de ce jour-là, et de plus récents manquent peut-être. Demande à la personne qui s’occupe du serveur si elle a remis une sauvegarde. Sinon, quelqu’un d’autre l’a fait.",
  "alert.adults.certificate_expiring": "Le certificat de Vilicus arrive à sa fin",
  "alert.adults.certificate_expiring.do":
    "Après ce jour, les navigateurs refuseront d’ouvrir Vilicus. Rappelle à la personne qui s’occupe du serveur de le renouveler.",
  "alert.adults.audit_chain_broken": "Le journal d’audit a été modifié ou abîmé",
  "alert.adults.audit_chain_broken.do":
    "Il dit qui a fait quoi dans Vilicus, et ce qu’il dit d’avant est peut-être faux. Tes données ne sont pas touchées. L’administration a la même alerte\u202f: demande ce qui s’est passé, et demande aussi à quelqu’un d’autre si la réponse ne te convainc pas.",
  "alert.adults.private_destination_named": "Vilicus peut maintenant joindre un serveur du réseau de la maison",
  "alert.adults.private_destination_named.do":
    "C’est l’administration qui l’a nommé. Si personne chez toi ne connaît ce serveur, demande pourquoi.",
  "alert.adults.member_enrolled": "Quelqu’un est maintenant membre du foyer",
  "alert.adults.member_enrolled.do":
    "Si tu ne connais pas cette personne, ou si on ne t’a rien dit, demande tout de suite à la personne qui s’occupe du serveur. Cette version ne sait pas encore retirer un membre.",
  "alert.adults.private_destination_removed": "Vilicus ne peut plus joindre un serveur du réseau de la maison",
  "alert.adults.private_destination_removed.do":
    "C’est l’administration qui l’a retiré. Si tes alertes passaient par ce serveur, plus aucune notification ne t’arrive, et tu ne les trouves plus qu’ici.",
  "alert.adults.audit_sink_set": "La fin du journal d’audit est maintenant copiée sur un autre serveur",
  "alert.adults.audit_sink_set.do":
    "C’est l’administration qui l’a mis en place. Un serveur d’avant ne reçoit plus rien. Si tu ne connais pas ce serveur, demande à qui il est.",
  "alert.adults.audit_sink_removed": "Le journal d’audit n’est plus copié sur un autre serveur",
  "alert.adults.audit_sink_removed.do":
    "C’est l’administration qui a retiré ce serveur. Quelqu’un qui a la main sur le serveur de Vilicus pourrait maintenant modifier le journal sans que ça se voie. Demande pourquoi.",
  "alert.adults.audit_sink_unreached": "Le serveur qui garde la copie du journal d’audit ne prend plus rien",
  "alert.adults.audit_sink_unreached.do":
    "Tant que ça dure, un changement du journal ne se verrait pas de là-bas. Demande à la personne qui s’occupe du serveur de regarder si ce serveur fonctionne.",
  "alert.adults.administrator_recovered": "L’administration de Vilicus a une nouvelle clé d’accès",
  "alert.adults.administrator_recovered.do":
    "Quelqu’un s’est servi du papier de secours de l’administration, et ce qu’elle avait avant ne marche plus. Ça n’ouvre rien de ce qui est à toi. Si personne chez toi ne l’a fait, quelqu’un a ce papier et la main sur le serveur\u202f: débranche le serveur du réseau avant de t’en resservir.",
  "alert.adults.admin_code_replacing": "L’administration a demandé un nouveau papier de secours",
  "alert.adults.admin_code_replacing.do":
    "Celui qui existe est peut-être perdu, ou lu par quelqu’un d’autre. Il reste valable jusqu’à ce que le serveur ait fait le suivant. Si personne chez toi ne l’a demandé, quelqu’un d’autre a le navigateur et la clé d’accès de l’administration\u202f: préviens tout de suite la personne qui s’occupe du serveur.",
  "alert.adults.administrator_unchecked": "Personne n’a vérifié à qui est la clé d’accès de l’administration",
  "alert.adults.administrator_unchecked.do":
    "Cette étape a été sautée sur le serveur\u202f: la clé est peut-être à quelqu’un d’autre. Demande à la personne qui s’occupe du serveur de faire vérifier\u202f: elle demande un autre papier de secours dans l’administration, puis lance «\u202fsudo vilicus bootstrap finish\u202f» sur le serveur.",
  "alert.adults.wrong_passphrases_at_host": "Quelqu’un a échoué plusieurs fois de suite, sur le serveur, à agir au nom d’un membre",
  "alert.adults.wrong_passphrases_at_host.do":
    "Si ce n’était pas ce membre, quelqu’un qui contrôle le serveur essaie de deviner ce qui déverrouille ses données. Cherche qui c’est.",
  "alert.adults.adult_added": "Un autre adulte a été ajouté au foyer",
  "alert.adults.adult_added.do":
    "Cette personne n’a encore aucune donnée du foyer. Chaque adulte peut la refuser, pendant un jour au moins\u202f: sous «\u202fAdultes ajoutés\u202f», ou sur le serveur avec «\u202fsudo vilicus member veto\u202f». Si personne ne t’en a parlé, demande au membre au nom de qui c’est fait. Si ce n’est pas lui, quelqu’un peut agir à sa place sur le serveur\u202f: refuse la nouvelle personne, coupe le serveur du réseau et cherche qui.",
  "alert.adults.addition_ended": "Finalement, quelqu’un n’a pas été ajouté au foyer",
  "alert.adults.addition_ended.do":
    "Le délai était passé, les données du membre qui faisait l’ajout ont été verrouillées, ou Vilicus s’est arrêté. Pour faire cet ajout quand même, il faut recommencer sur le serveur.",
  "alert.adults.adult_admitted": "Un adulte ajouté est admis dans le foyer",
  "alert.adults.adult_admitted.do":
    "Personne ne l’a refusé à temps. Cet adulte a ce que le foyer partage dès qu’il déverrouille à nouveau. S’il ne doit pas l’avoir, fais-le suspendre sur le serveur avec «\u202fsudo vilicus member suspend\u202f».",
  "alert.adults.addition_taken_over": "Un adulte a repris un ajout à son compte",
  "alert.adults.addition_taken_over.do":
    "Depuis une suspension, aucun adulte ne répondait de cette personne. Le délai pour la refuser a recommencé\u202f: «\u202fAdultes ajoutés\u202f» dit jusqu’à quand.",
  "alert.adults.adult_refused": "Une personne ajoutée au foyer a été refusée",
  "alert.adults.adult_refused.do":
    "Elle ne peut plus se connecter et n’a rien reçu de ce que le foyer partage. Ce qu’elle a enregistré est perdu. Pour l’ajouter quand même, il faut recommencer sur le serveur. Si personne ne t’en a parlé, demande à l’adulte nommé ici si c’était bien lui.",
  "alert.adults.member_suspended": "Un membre est suspendu",
  "alert.adults.member_suspended.do":
    "Ses sessions sont terminées partout, et ce membre ne peut plus entrer avant la fin de la suspension, que cette version ne sait pas encore lever. Aucune de ses données n’est perdue. Une personne que ce membre a ajoutée attend qu’un autre adulte reprenne l’ajout à son compte, sous «\u202fAdultes ajoutés\u202f». Si personne ne t’en a parlé, demande au membre au nom de qui c’est fait\u202f: quelqu’un d’autre l’a peut-être fait sur le serveur.",
  "alert.adults.exposure_changing": "L’endroit d’où on peut joindre Vilicus va changer",
  "alert.adults.exposure_changing.do":
    "Une autre alerte dit ensuite d’où on peut le joindre. Si elle ne vient pas, ou si personne ne t’a parlé de ce changement, demande qui a accès au serveur.",
  "alert.adults.exposure_changed": "L’endroit d’où on peut joindre Vilicus a changé",
  "alert.adults.exposure_changed.do": "Si personne ne t’en a parlé, demande qui a accès au serveur.",
  "alert.adults.exposure_unknown": "Vilicus ne sait pas d’où on peut le joindre",
  "alert.adults.exposure_unknown.do":
    "Quelqu’un a changé ce réglage sur le serveur. La page de connexion est peut-être visible depuis internet. «\u202fsudo vilicus status\u202f» sur le serveur regarde à nouveau. Si personne ne t’en a parlé, demande qui a accès au serveur.",
  "alert.adults.device_paired": "Un navigateur a été associé à un membre sur le serveur",
  "alert.adults.device_paired.do":
    "Avec ce navigateur et une clé d’accès du membre, on entre à sa place. Si c’est ton compte et que ce n’était pas toi, ou si le membre n’en sait rien, demande qui a accès au serveur. Un adulte peut y suspendre le membre.",
  "alert.adults.member_reenrolled": "Un membre qui avait perdu ses clés d’accès est revenu, depuis le serveur",
  "alert.adults.member_reenrolled.do":
    "Cette personne a créé une nouvelle clé d’accès, avec un jeton du serveur. Si c’est ton compte et que ce n’était pas toi, ou si le membre n’en sait rien, quelqu’un d’autre peut entrer à sa place\u202f: suspends le membre sur le serveur, et demande qui y a accès.",
  "alert.adults.account_changed": "Un compte a été changé",
  "alert.adults.account_changed.do":
    "Si c’est le tien et que ce n’était pas toi, ou s’il y a une clé d’accès ou un navigateur de plus que ceux que tu connais, quelqu’un d’autre est entré à ta place\u202f: regarde «\u202fTon compte\u202f» et retire la clé d’accès et le navigateur qui ne sont pas à toi. Si c’est le compte de quelqu’un d’autre, demande à cette personne si c’était bien elle. Un adulte peut suspendre un membre sur le serveur.",
  "alert.adults.kill_switch_triggered": "Tous les assistants et les plugins ont été arrêtés",
  "alert.adults.kill_switch_triggered.do":
    "Ce que chacun avait déverrouillé a été verrouillé en même temps\u202f: déverrouille-le comme d’habitude. Ils restent arrêtés jusqu’à ce qu’un adulte les laisse agir à nouveau, depuis l’avis sur chaque page. Demande d’abord pourquoi ils ont été arrêtés.",
  "alert.adults.kill_switch_lifted": "Un adulte a laissé les assistants et les plugins agir à nouveau",
  "alert.adults.kill_switch_lifted.do":
    "Il faut pour cela la clé d’accès de cet adulte. Si ce n’était pas lui, arrête tout encore une fois, et regarde avec lui qui peut utiliser ses appareils.",
  "alert.administrator.migration_failed": "Un fichier n’a pas pu passer à la nouvelle version",
  "alert.administrator.migration_failed.do":
    "Le fichier est gardé tel quel, et cette partie de Vilicus ne tourne pas pour ces données. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.newer_than_code": "Un fichier est plus récent que cette version de Vilicus",
  "alert.administrator.newer_than_code.do":
    "Cette partie de Vilicus ne tourne pas pour ces données. Une version plus ancienne a-t-elle été installée\u202f? Remets la plus récente.",
  "alert.administrator.dead_letter": "Une partie de Vilicus n’a pas réussi à traiter un événement",
  "alert.administrator.dead_letter.do":
    "Vilicus garde l’événement à part, et les suivants passent. Cette version ne sait pas encore le renvoyer. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.module_faulted": "Une partie de Vilicus a échoué et est arrêtée",
  "alert.administrator.module_faulted.do":
    "Ce qu’elle était en train de faire a été annulé, et elle ne fait plus rien pour ces données. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.event_expired": "Un événement a attendu trop longtemps",
  "alert.administrator.event_expired.do":
    "La partie de Vilicus qui devait le recevoir n’était pas là à temps. L’événement est gardé à part, et cette version ne sait pas encore le renvoyer. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.no_space_to_migrate": "Le disque du serveur est trop plein",
  "alert.administrator.no_space_to_migrate.do":
    "Un fichier n’a pas pu passer à la nouvelle version, et il est gardé tel quel. Libère de la place sur le disque\u202f: Vilicus réessaie au prochain déverrouillage.",
  "alert.administrator.file_not_served": "Un fichier n’a pas pu être ouvert",
  "alert.administrator.file_not_served.do":
    "Rien de ce qu’il contient n’est montré avant le prochain déverrouillage, où Vilicus réessaie. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.malformed_outbox_row": "Un événement dans un fichier n’a pas pu être lu",
  "alert.administrator.malformed_outbox_row.do":
    "Vilicus l’a laissé de côté, et les suivants passent. Le fichier est peut-être abîmé. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.link_refused": "Un lien entre deux parties de Vilicus a été refusé",
  "alert.administrator.link_refused.do":
    "Il ne menait à rien qui existe, et n’a pas été gardé. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.consumer_stuck": "Une partie de Vilicus ne se termine pas",
  "alert.administrator.consumer_stuck.do":
    "Elle ne sert plus ces données avant un redémarrage de Vilicus\u202f: «\u202fsudo systemctl restart vilicus.target\u202f».",
  "alert.administrator.clocks_moved": "L’horloge du serveur a bougé",
  "alert.administrator.clocks_moved.do":
    "Aucun délai n’était en cours, donc rien n’est arrêté. Vérifie que le serveur règle son horloge tout seul.",
  "alert.administrator.core_db_opened_late":
    "Vilicus n’a pu ouvrir son propre fichier qu’un moment après son démarrage",
  "alert.administrator.core_db_opened_late.do":
    "Jusque-là, aucun délai n’a avancé et aucune alerte n’est partie. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.intruder_refused": "Un programme a essayé de parler à Vilicus à la place d’un autre",
  "alert.administrator.intruder_refused.do":
    "Vilicus l’a refusé. Aucun programme du serveur ne devrait faire ça. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.socket_stuck": "Un programme du serveur empêche Vilicus de répondre aux autres",
  "alert.administrator.socket_stuck.do":
    "Arrête ce programme. Si ça ne suffit pas, redémarre Vilicus\u202f: «\u202fsudo systemctl restart vilicus.target\u202f». Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.egress_proxy_away": "Vilicus ne peut pas joindre le réseau",
  "alert.administrator.egress_proxy_away.do":
    "Tant que ça dure, il n’envoie pas de notification, entre autres. Son journal dit pourquoi\u202f: «\u202fsudo journalctl -u vilicus-egress\u202f».",
  "alert.administrator.audit_writer_away": "Le journal d’audit ne prend plus d’entrée",
  "alert.administrator.audit_writer_away.do":
    "Tant que ça dure, Vilicus refuse ce qui ne peut pas être annulé, et garde les entrées du reste de côté. Son journal dit pourquoi\u202f: «\u202fsudo journalctl -u vilicus-audit\u202f».",
  "alert.administrator.audit_spool_full": "Il n’y a presque plus de place pour les entrées du journal d’audit",
  "alert.administrator.audit_spool_full.do":
    "Le journal n’en prend plus, et celles qui attendent remplissent la place. Vilicus refuse de plus en plus de choses tant que ce n’est pas réglé. Son journal dit pourquoi\u202f: «\u202fsudo journalctl -u vilicus-audit\u202f».",
  "alert.administrator.audit_spool_altered": "Quelqu’un a modifié une entrée qui attendait le journal d’audit",
  "alert.administrator.audit_spool_altered.do":
    "Elle manque maintenant dans le journal. Seul quelqu’un qui a la main sur le serveur peut faire ça. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.audit_entry_lost": "Il manque peut-être une entrée dans le journal d’audit",
  "alert.administrator.audit_entry_lost.do":
    "Quelque chose a été fait ou refusé, et le journal ne l’a peut-être pas. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.audit_entry_refused": "Une entrée ne sera pas dans le journal d’audit",
  "alert.administrator.audit_entry_refused.do":
    "Le journal en a une autre à sa place, ou elle n’est plus lisible. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.audit_log_replaced": "Un autre journal d’audit a pris la place du dernier",
  "alert.administrator.audit_log_replaced.do":
    "Si tu as commencé un nouveau journal, c’est normal. Sinon, cherche l’ancien dans tes sauvegardes. L’alerte revient chaque jour tant que tu n’as pas lancé «\u202fsudo vilicus audit acknowledge\u202f» sur le serveur. La marquer comme vue ne le fait pas.",
  "alert.administrator.audit_end_lost": "Le journal d’audit a perdu ses dernières entrées",
  "alert.administrator.audit_end_lost.do":
    "Sa fin a été coupée, une ancienne copie a été remise, ou le fichier est abîmé. Si tu ne l’as pas voulu, garde une copie du journal, et cherche le dernier entier dans tes sauvegardes. L’alerte revient chaque jour tant que tu n’as pas lancé «\u202fsudo vilicus audit acknowledge\u202f» sur le serveur. La marquer comme vue ne le fait pas.",
  "alert.administrator.audit_end_unchecked": "Vilicus ne sait pas si le journal d’audit a encore sa fin",
  "alert.administrator.audit_end_unchecked.do":
    "Si elle a été coupée, ça ne se voit pas pour l’instant. Sur le serveur, lance «\u202fsudo vilicus audit verify\u202f».",
  "alert.administrator.audit_chain_broken": "Le journal d’audit a été modifié ou abîmé",
  "alert.administrator.audit_chain_broken.do":
    "Garde une copie du journal tel qu’il est, et cherche ce qui l’a changé. Sur le serveur, «\u202fsudo vilicus status\u202f» dit à quel endroit, et «\u202fsudo vilicus audit verify\u202f» le vérifie de nouveau. Les adultes ont aussi cette alerte.",
  "alert.administrator.audit_chain_unchecked": "Le journal d’audit n’a pas été vérifié depuis deux semaines",
  "alert.administrator.audit_chain_unchecked.do":
    "Chaque vérification échoue, donc un changement ne se verrait pas. Sur le serveur, lance «\u202fsudo vilicus audit verify\u202f».",
  "alert.administrator.member_enrolled": "Le foyer a son premier membre",
  "alert.administrator.member_enrolled.do":
    "Si ce n’est ni toi ni quelqu’un que tu as laissé faire, quelqu’un d’autre a l’administration ou la main sur le serveur, et rien dans ce foyer n’est à toi seulement. Arrête Vilicus avec «\u202fsudo systemctl stop vilicus.target\u202f», et cherche qui c’est avant de tout refaire.",
  "alert.administrator.household_unknown": "Les fichiers de Vilicus ne vont pas ensemble",
  "alert.administrator.household_unknown.do":
    "L’un est plus ancien que les autres, ou ils viennent de deux installations. Aucun membre ne peut se connecter. Rien n’est perdu\u202f: remets ensemble tous les fichiers d’une même sauvegarde, puis lance «\u202fsudo systemctl restart vilicus.target\u202f».",
  "alert.administrator.gateway_socket_missing": "Vilicus n’a pu répondre à personne sur le réseau",
  "alert.administrator.gateway_socket_missing.do":
    "Si ça recommence, lance «\u202fsudo systemctl restart vilicus.target\u202f» sur le serveur. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "alert.administrator.certificate_expiring": "Le certificat de Vilicus arrive à sa fin",
  "alert.administrator.certificate_expiring.do":
    "Après ce jour, les navigateurs refuseront d’ouvrir Vilicus. Mets-en un renouvelé à sa place sur le serveur.",
  "alert.administrator.notifications_held": "Il y a eu trop de notifications en une heure",
  "alert.administrator.notifications_held.do":
    "Vilicus en a retenu. La prochaine parlera de tout ce qui attend, et aucune alerte n’est perdue\u202f: chacune est sur cette page, dans le compte concerné.",
  "alert.administrator.administrator_unchecked":
    "Personne n’a vérifié que la clé d’accès de l’administration est la tienne",
  "alert.administrator.administrator_unchecked.do":
    "Cette étape a été sautée sur le serveur\u202f: la clé est peut-être à quelqu’un d’autre. Demande un autre papier de secours depuis l’accueil, puis lance «\u202fsudo vilicus bootstrap finish\u202f» sur le serveur, avec une fenêtre privée ouverte.",
  "alert.administrator.account_changed": "Ton compte a été changé",
  "alert.administrator.account_changed.do":
    "Si c’était toi, il n’y a rien à faire. Sinon, ou s’il y a une clé d’accès ou un navigateur de plus que ceux que tu connais, quelqu’un d’autre est entré à ta place. Regarde «\u202fTon compte\u202f», retire la clé d’accès qui n’est pas à toi, et préviens tout de suite la personne qui s’occupe du serveur.",
  "alert.administrator.alerts_dropped": "Il y avait trop d’alertes pour toutes les garder",
  "alert.administrator.alerts_dropped.do":
    "Certaines, qui ne concernaient pas la sécurité, ont disparu et ne sont pas montrées ici. Le journal du serveur en dit plus\u202f: «\u202fsudo journalctl -u vilicus-core\u202f».",
  "text.foreign": "{words:text}",
  "text.empty": "Ce texte est vide.",
  "content.asking": "En attente du contenu.",
  "content.frame": "Contenu venu de l’extérieur du foyer",
  "content.stranger": "Une personne extérieure au foyer a écrit ce qui est dans ce cadre. Rien de ce qu’il contient ne vient de Vilicus.",
  "content.frame_empty": "Si le cadre reste vide, affiche le contenu de nouveau.",
  "content.no_frame":
    "Vilicus ne peut pas montrer ce contenu\u202f: une partie du serveur ne fonctionne pas. La personne qui a installé Vilicus peut la démarrer.",
  "content.cut": "Une partie de ce contenu ne peut pas être montrée.",
  "content.links": "Où mènent les liens de ce contenu",
  "content.links.explanation":
    "Vilicus a fait cette liste. Les liens ne s’ouvrent pas ici. Pour en ouvrir un, lis son adresse, puis copie-la et colle-la en haut d’un nouvel onglet.",
  "content.links.missing": "Ce contenu a plus de liens que cette liste n’en montre.",
  "content.link.says": "Le contenu dit\u202f:",
  "content.link.words": "{words:text}",
  "content.link.no_text": "Un lien sans texte",
  "content.link.web": "Site web",
  "content.link.mail": "Adresse e-mail",
  "content.link.phone": "Numéro de téléphone",
  "content.link.script": "Pas un site web",
  "content.link.app": "Pour une autre application, pas un site web",
  "content.link.incomplete": "Adresse incomplète",
  "content.link.too_long": "Adresse trop longue pour être montrée",
  "content.link.runs": "N’utilise pas cette adresse\u202f: elle peut lancer un programme, ou quelque chose dans ton navigateur.",
  "content.link.user": "Ce qui est avant le @ ne dit pas où mène ce lien. Le vrai site est celui écrit au-dessus.",
  "content.link.long_name": "Regarde la fin de ce nom, en lettres foncées\u202f: elle seule dit à qui est ce site.",
  "content.link.lookalike":
    "Ce nom est écrit en code, car il contient des accents ou des lettres d’un autre alphabet. Il peut imiter un nom que tu connais.",
  "content.link.copy": "Copier l’adresse",
  "content.link.copied": "Adresse copiée",
  "content.link.not_copied": "L’adresse n’a pas été copiée. Sélectionne-la, puis copie-la toi-même.",
  "action.again": "Réessayer",
  "action.again.busy": "Nouvel essai en cours",
  "error.retryable": "Vilicus n’a pas pu te répondre. Réessaie dans un instant.",
  "error.not_retryable": "Vilicus a refusé cette demande. Ce n’est pas la peine de réessayer.",
  "error.unknown_outcome":
    "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait\u202f: en recommençant, tu risques de le faire deux fois.",
  "error.gateway.bad_host":
    "Vilicus ne répond pas à cette adresse. Utilise celle que t’a donnée la personne qui l’a installé.",
  "error.gateway.other_host":
    "Vilicus ne répond pas à cette adresse. Utilise celle que t’a donnée la personne qui l’a installé.",
  "error.gateway.cross_site": "Vilicus n’accepte cette demande que depuis ses propres pages. Recharge la page.",
  "error.gateway.not_found": "Vilicus n’a pas trouvé ce qu’il fallait pour cette page. Recharge-la.",
  "error.gateway.method_not_allowed": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.query_refused": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_refused": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_invalid":
    "Vilicus n’a pas pu lire ce que cette page a envoyé. Copie ce que tu as écrit, puis recharge la page.",
  "error.gateway.body_too_large": "C’est trop volumineux pour Vilicus. Essaie avec moins de contenu.",
  "error.gateway.body_not_json": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_too_slow": "Ta demande a mis trop de temps à arriver. Réessaie dans un instant.",
  "error.gateway.core_unavailable": "Vilicus est en train de démarrer, ou il est arrêté.",
  "error.gateway.outcome_unknown":
    "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait\u202f: en recommençant, tu risques de le faire deux fois.",
  "error.gateway.unexpected_reply":
    "Une erreur empêche Vilicus de répondre. Préviens la personne qui s’occupe du serveur\u202f: le journal en donne les détails.",
  "error.core.stopping": "Vilicus est en train de s’arrêter ou de redémarrer.",
  "error.core.busy": "Vilicus a trop de demandes en cours. Réessaie dans un instant.",
  "error.core.no_answer":
    "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait\u202f: en recommençant, tu risques de le faire deux fois.",
  "error.core.unsendable":
    "Une erreur empêche Vilicus de répondre. Préviens la personne qui s’occupe du serveur\u202f: le journal en donne les détails.",
  "error.core.unsupported": "Cette version de Vilicus ne permet pas cette action.",
  "error.core.storage_unavailable":
    "Vilicus ne peut pas lire ses données. Préviens la personne qui s’occupe du serveur\u202f: le journal en donne les détails.",
  "error.core.not_recorded":
    "Vilicus ne l’a pas fait, car il ne peut pas l’écrire dans son journal d’audit. Préviens la personne qui s’occupe du serveur.",
  "error.instance.no_name":
    "Vilicus n’a pas encore de nom, et il en faut un pour les clés d’accès. La personne qui l’a installé doit terminer la configuration.",
  "error.setup.code_mistyped":
    "Ce n’est pas un code de configuration\u202f: un caractère est faux, manque ou est en trop. Compare-le avec celui que montre le serveur.",
  "error.setup.code_refused":
    "Ce n’est pas le code que Vilicus attend. Sur le serveur, «\u202fsudo vilicus status\u202f» montre le bon.",
  "error.setup.code_expired":
    "Ce code n’est plus valable. Sur le serveur, «\u202fsudo vilicus bootstrap token\u202f» t’en donne un nouveau.",
  "error.setup.code_used":
    "Ce code a déjà servi, et chacun ne sert qu’une fois. Sur le serveur, «\u202fsudo vilicus bootstrap token\u202f» t’en donne un nouveau. Si quelqu’un d’autre s’est servi de celui-ci, cela ferme aussi la configuration ouverte avec.",
  "error.setup.too_many_tries":
    "Trop d’essais sont venus de l’adresse de cet appareil. Attends une demi-minute, puis réessaie. Si ce n’était pas toi, ouvre cette page sur un appareil du même réseau que le serveur, ou sur le serveur lui-même, à l’adresse https://127.0.0.1:8444",
  "error.setup.session_ended":
    "Ce navigateur n’a plus la configuration\u202f: il a attendu trop longtemps, ou un nouveau code a été créé. Sur le serveur, «\u202fsudo vilicus bootstrap token\u202f» t’en donne un nouveau. Recharge ensuite cette page.",
  "error.setup.secret_not_copied":
    "Un de ces groupes ne correspond pas au secret. Compare ton papier avec le secret, et corrige le papier.",
  "error.setup.secret_over":
    "Le secret de ton papier ne sert plus à rien\u202f: Vilicus a redémarré, ou n’a pas pu le garder. Raye-le, et recommence avec un nouveau.",
  "error.setup.from_outside":
    "Tant que Vilicus n’a pas d’administrateur, il ne répond qu’au réseau du foyer, et ton proxy inverse dit que cet appareil vient d’internet. Si l’appareil est chez toi, c’est que ta box le fait sortir puis rentrer. Sur le serveur, le README du paquet, dans /usr/share/doc/vilicus, dit quoi faire.",
  "error.setup.name_refused":
    "Ce n’est pas un nom entier. Il lui faut un point, comme dans home.example.org, et ni port ni chemin.",
  "error.setup.name_is_address": "C’est une adresse en chiffres, et il faut un nom pour les clés d’accès.",
  "error.setup.name_not_reached":
    "Vilicus n’a pas pu établir que ce navigateur l’a joint à ce nom. Recharge cette page et vérifie à nouveau.",
  "error.login.refused":
    "Vilicus n’accepte pas cette clé d’accès. Essaies-en une autre, ou demande à la personne qui administre Vilicus.",
  "error.passkey.changed":
    "Cette clé d’accès a changé depuis son enregistrement, et Vilicus ne l’accepte plus. Connecte-toi avec une autre, puis enregistre celle-ci à nouveau. Si tu n’en as pas d’autre, demande à la personne qui administre Vilicus.",
  "error.login.expired": "Cela a pris trop de temps, ou cet essai a déjà servi. Connecte-toi à nouveau.",
  "error.login.unchecked":
    "Personne ne se connecte ici avant la vérification sur le serveur. Continue là-bas, et connecte-toi quand il le dit. Si la commande y a été interrompue, l’administrateur du serveur doit relancer la même.",
  "error.check.of_member":
    "C’est la clé d’accès d’un membre du foyer, pas celle de l’administrateur. Si les deux sont à toi, réessaie avec celle de l’administrateur. Si tu n’as que celle-ci, arrête-toi là.",
  "error.check.passkey_copied":
    "C’est bien la clé d’accès de l’administrateur, mais son compteur est revenu en arrière\u202f: il en existe peut-être une copie, donc elle n’est pas acceptée. Si tu as le code de secours de l’administrateur, reviens avec lui sur le serveur. Sinon, recommence l’installation.",
  "error.check.not_awaited":
    "Ta clé d’accès est la bonne, mais le serveur n’attend aucun nombre. Lance la commande sur le serveur, puis utilise ta clé d’accès ici quand elle demande le nombre.",
  "error.registration.expired": "Cela a pris trop de temps, ou cet essai a déjà servi. Recommence.",
  "error.registration.refused": "Vilicus ne peut pas prendre cette clé d’accès. Essaie avec un autre appareil.",
  "error.session.ended": "Ta session est terminée. Connecte-toi à nouveau.",
  "error.session.unproven": 
    "Vilicus te redemande ta clé d’accès. Ouvre Vilicus dans un autre onglet pour la donner, puis reviens et réessaie. Ce qui est sur cette page y reste.",
  "error.request.unsigned": "Ce navigateur n’a pas signé ce qu’il a envoyé. Reconnecte-toi.",
  "error.request.refused": 
    "Vilicus n’a pas reconnu ce navigateur. Reconnecte-toi\u202f: cela met aussi fin à la session qu’il avait, si quelqu’un l’a copiée.",
  "error.request.replayed":
    "Ce navigateur et Vilicus ne savent plus où en était ta session. Cela arrive quand les données du navigateur viennent d’une sauvegarde. Reconnecte-toi.",
  "error.session.renewed": "Ta session a changé entre-temps. Rien n’a été fait. Réessaie.",
  "error.member.name": "Vilicus ne peut pas afficher ce nom. Prends-en un de 1 à 40\u00a0caractères, et pas un code.",
  "error.pairing.code_mistyped": "Ce n’est pas un code d’association. Compare-le avec celui que montre le serveur.",
  "error.pairing.code_refused": "Vilicus n’accepte pas ce code d’association. Le serveur en donne un nouveau.",
  "error.device.not_paired": "Vilicus ne connaît pas ce navigateur. Il faut l’associer de nouveau.",
  "error.device.other_member":
    "Ce navigateur est associé à une autre personne du foyer. Connecte-toi sur ton appareil, ou dans un profil de navigateur à toi.",
  "error.device.refused": "Vilicus n’a pas reconnu la clé de ce navigateur. Il faut l’associer de nouveau.",
  "error.step_up.unknown": "Il n’y a plus rien à confirmer ici. Repars de l’action que tu voulais faire.",
  "error.step_up.altered":
    "Ce que tu as confirmé n’est pas ce qui était demandé à Vilicus. Recharge la page et recommence.",
  "error.step_up.used": "Cette demande a déjà été confirmée ou tentée. Regarde si c’est fait avant de recommencer.",
  "error.step_up.expired": "Cela a pris trop de temps. Recommence.",
  "error.step_up.refused":
    "Vilicus n’accepte pas cette clé d’accès pour cette demande. Recommence avec une des tiennes.",
  "error.step_up.failed": "Tu as confirmé, mais Vilicus n’a pas pu le faire. Rien n’a changé.",
  "error.step_up.unrecorded":
    "Vilicus l’a fait, mais son journal d’audit ne l’a peut-être pas. Préviens la personne qui s’occupe du serveur.",
  "error.step_up.in_doubt":
    "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait\u202f: en recommençant, tu risques de le faire deux fois.",
  "error.instance.admin_only": "Seule la personne qui administre Vilicus peut faire cela.",
  "error.push.host":
    "Ce n’est pas un nom de serveur, ou pas un port. Un nom ressemble à push.example.org, et un port est un nombre de 1 à 65535.",
  "error.push.topic":
    "Vilicus ne peut pas utiliser ce sujet. Recharge cette page pour en avoir un autre.",
  "error.push.token":
    "Ce n’est pas un jeton d’accès. Copie-le à nouveau, sans espace.",
  "error.push.guessable":
    "Quelqu’un pourrait deviner ce sujet. Recharge cette page pour en avoir un autre.",
  "error.push.too_many":
    "Vilicus a envoyé beaucoup de tests depuis une heure. Attends un peu, puis envoies-en un autre.",
  "error.push.not_sent":
    "Le test n’est pas parti. Le nom du serveur est peut-être faux, ou son certificat. Un serveur à la maison doit d’abord être nommé. Ou Vilicus vient de démarrer. Vérifie cela, puis envoies-en un autre.",
  "error.push.over":
    "Ce test est terminé. Envoies-en un autre.",
  "error.push.reference":
    "Ce ne sont pas les lettres et chiffres du dernier test. Regarde la notification la plus récente.",
  "error.private_destination.host":
    "Ce n’est pas le nom d’un serveur. Écris un nom comme push.home.arpa, sans https:// et pas une adresse.",
  "error.private_destination.port": "Ce n’est pas un port. C’est un nombre de 1 à 65535.",
  "error.private_destination.range":
    "Ce n’est pas une plage d’un réseau de maison. Écris sa première adresse et sa longueur, comme 192.168.1.0/24. Elle est dans 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 ou fc00::/7.",
  "error.private_destination.too_many": "Il y a trop de serveurs dans la liste. Retires-en un qui ne sert plus.",
  "error.private_destination.unknown": "Ce serveur n’est plus dans la liste. Recharge la page.",
  "error.unlock.passphrase": "Cette phrase secrète ne déverrouille pas tes données. Relis ce que tu as tapé. Le prochain essai doit attendre\u202f: une seconde d’abord, plus longtemps à chaque fois, et jusqu’à cinq minutes.",
  "error.unlock.tries_used": "La phrase secrète était fausse trop de fois de suite. Montre avec ta clé d’accès que c’est toi, et tu pourras réessayer.",
  "error.unlock.too_soon": "La dernière phrase secrète était fausse, donc le prochain essai doit attendre, jusqu’à cinq minutes. Réessaie plus tard.",
  "error.unlock.in_flight": "Tes données sont déjà en train d’être déverrouillées, dans un autre onglet ou navigateur. Réessaie dans un instant.",
  "error.unlock.locked_meanwhile": "Tes données ont été verrouillées pendant que tu les déverrouillais, et le restent. Déverrouille-les à nouveau si tu veux.",
  "error.unlock.window": "Tes données peuvent rester déverrouillées un jour au plus. Choisis une durée plus courte.",
  "error.unlock.keys_refused": "Les clés sur le serveur ne sont pas celles que Vilicus a écrites. Tes données restent verrouillées, quelle que soit la phrase secrète, et chaque adulte en est averti. Demande à la personne qui administre Vilicus.",
  "error.setup.other_household": "Les fichiers du serveur ont un foyer que Vilicus ne connaît pas. Personne ne peut être ajouté avant que tous les fichiers d’une même sauvegarde soient remis en place.",
  "error.member_addition.over":
    "Cette personne n’attend plus\u202f: quelqu’un l’a refusée, ou a repris son ajout à son compte.",
  "error.member_addition.admitted":
    "Cette personne a été admise entre-temps et a ce que le foyer partage. Si elle ne doit pas l’avoir, fais-la suspendre sur le serveur avec «\u202fsudo vilicus member suspend\u202f».",
  "error.kill_switch.not_kept": "Tout est arrêté, mais le serveur n’a pas pu l’enregistrer\u202f: cela tient jusqu’au prochain redémarrage de Vilicus, et personne n’a été prévenu. Essaie encore une fois.",
  "error.kill_switch.changed": "Cela a changé entre-temps. Regarde à nouveau.",
  "error.kill_switch.not_theirs": "Seul un adulte peut laisser les assistants agir à nouveau. Demande à l’un d’eux.",
  "error.clock.not_suspended": "Il n’y a plus rien à confirmer au sujet de l’horloge.",
  "error.clock.moved_again":
    "L’horloge a encore bougé, ou Vilicus a redémarré. Regarde l’heure à nouveau, puis confirme.",
  "error.clock.not_theirs": "Tu ne peux pas le confirmer toi-même. Demande à un autre adulte.",
  "error.audit_sink.url":
    "Vilicus ne peut rien envoyer à cette adresse. C’est https://, le nom d’un serveur, son port si ce n’est pas 443, et un chemin fait de lettres sans accent, de chiffres, de tirets, de points et de barres obliques.",
  "error.audit_sink.unknown": "Ce puits n’est plus en place. Recharge la page.",
  "error.passphrase.unchanged": "C’est la phrase secrète que tu as déjà. Choisis-en une autre.",
  "error.unlock.needed": "Tes données doivent être déverrouillées pour cela. Déverrouille-les, et recommence.",
  "error.passkey.last": "C’est ta seule clé d’accès. Ajoutes-en d’abord une autre.",
  "error.passkey.confirms_itself":
    "Tu as confirmé avec la clé d’accès que tu veux retirer. Recommence, et confirme avec une autre\u202f: c’est elle qui reste, elle doit donc fonctionner.",
  "error.passphrase.not_admitted":
    "Tu ne peux changer ta phrase secrète que quand tu as ce que le foyer partage. «\u202fAdultes ajoutés\u202f» dit où ça en est. Rien n’a changé.",
  "error.passphrase.no_room":
    "Le serveur n’a pas assez de place sur son disque pour changer tes clés. Rien n’a changé. Préviens la personne qui s’en occupe.",
  "error.account.being_checked": "Ta clé d’accès, ou ce navigateur, doit encore être vérifiée sur le serveur. Termine d’abord cela là-bas, puis reviens.",
  "error.audit_log.unread": "Vilicus n’a pas pu lire son journal d’audit à l’instant. Cela ne veut pas dire qu’il est vide. Réessaie dans un moment.",
  "error.audit_log.in_flight": "Le journal d’audit est déjà en train d’être lu pour toi, dans un autre onglet ou navigateur. Réessaie dans un instant.",
  "error.audit_log.locked": "Tes données sont verrouillées, et ce que le journal d’audit dit de toi aussi. Déverrouille-les sur la page d’accueil.",
  "error.audit_log.page_over": "Vilicus ne sait plus où tu en étais dans le journal. Relis la fin du journal.",
  "error.passphrase.too_long": "Ta phrase secrète est trop longue.",
  "error.passphrase.character": "Ta phrase secrète contient un caractère difficile à retaper. Retire-le.",
  "error.passphrase.combining_marks": "Une lettre de ta phrase secrète porte trop d’accents. Retires-en quelques-uns.",
  "error.passphrase.too_short":
    "Ta phrase secrète est trop courte. Laisse le hasard choisir\u202f: cinq mots d’un dictionnaire ouvert sans regarder, ou 16\u00a0caractères.",
  "error.passphrase.too_guessable":
    "Ta phrase secrète est trop facile à deviner. Laisse le hasard choisir\u202f: cinq mots d’un dictionnaire ouvert sans regarder, ou 16\u00a0caractères.",
} as const satisfies Translation<"fr", typeof en>;
