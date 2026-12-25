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
  "setup.step.fingerprint":
    "Elle montre une empreinte SHA-256. L’avertissement à côté de l’adresse de cette page mène à son certificat, qui en a une aussi. Compare-les en entier\u202f: les deux-points et les majuscules ne comptent pas. Si le navigateur en montre deux, prends celle du certificat, pas celle de la clé publique. Si elle est coupée, clique dessus. Si elles sont différentes, arrête-toi là\u202f: cette page n’est pas celle de ton serveur.",
  "setup.step.code": "Elle montre aussi un code de configuration. Tape-le ici.",
  "setup.code": "Code de configuration",
  "setup.code.hint":
    "Les majuscules, les espaces et les tirets ne comptent pas. Le code sert une seule fois, et le serveur dit combien de temps il reste valable.",
  "setup.open_it": "Commencer la configuration",
  "setup.trying": "Vérification du code.",
  "setup.code_in_doubt":
    "Vilicus n’a pas répondu. Réessaie. S’il dit alors que le code a déjà servi, demandes-en un nouveau au serveur\u202f: sudo vilicus bootstrap token",
  "setup.open": "La configuration est ouverte",
  "setup.open.explanation":
    "À partir de maintenant, seul ce navigateur peut configurer Vilicus. L’étape suivante est de donner son nom à Vilicus, et cette version ne le permet pas encore.",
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
    "Vilicus ne s’ouvre que dans un navigateur associé. Si tu en as associé un, utilise-le dans sa fenêtre habituelle, pas en navigation privée. Si ses données ont été effacées, il faut l’associer de nouveau. Cette version de Vilicus ne sait pas encore le faire.",
  "device.no_storage": "Ce navigateur ne garde rien pour Vilicus",
  "device.no_storage.explanation":
    "Vilicus doit garder une clé dans ce navigateur. Autorise ce site à enregistrer des données dans les réglages du navigateur, puis recharge la page.",
  "device.busy": "Vilicus attend un autre onglet",
  "device.busy.explanation":
    "Un autre onglet de Vilicus attend encore une réponse dans ce navigateur. Ferme les onglets dont tu n’as pas besoin, puis réessaie.",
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
    "La plus petite qui contient l’adresse du serveur, comme 192.168.1.0/24, ou 192.168.1.20/32 pour cette seule adresse. Si le nom mène ailleurs, Vilicus ne se connecte pas.",
  "private.name_it": "Nommer ce serveur",
  "private.remove": "Retirer ce serveur",
  "private.back": "Revenir à la liste",
  "private.confirm.name":
    "Vilicus pourra joindre ce serveur, à une adresse de cette plage et sur ce port seulement. L’assistant et les plugins ne le pourront pas.",
  "private.confirm.remove":
    "Vilicus ne joindra plus ce serveur. Si des notifications passent par lui, plus personne ne les reçoit.",
  "private.confirm.told": "Chaque adulte du foyer est prévenu, et le journal d’audit le garde.",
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
    "Trop de codes sont venus de l’adresse de cet appareil. Attends une demi-minute, puis réessaie. Si ce n’était pas toi, ouvre cette page sur un appareil du même réseau que le serveur, ou sur le serveur lui-même, à l’adresse https://127.0.0.1:8444",
  "error.login.refused":
    "Vilicus n’accepte pas cette clé d’accès. Essaies-en une autre, ou demande à la personne qui administre Vilicus.",
  "error.passkey.changed":
    "Cette clé d’accès a changé depuis son enregistrement, et Vilicus ne l’accepte plus. Connecte-toi avec une autre, puis enregistre celle-ci à nouveau. Si tu n’en as pas d’autre, demande à la personne qui administre Vilicus.",
  "error.login.expired": "Cela a pris trop de temps, ou cet essai a déjà servi. Connecte-toi à nouveau.",
  "error.registration.expired": "Cela a pris trop de temps, ou cet essai a déjà servi. Recommence.",
  "error.registration.refused": "Vilicus ne peut pas prendre cette clé d’accès. Essaie avec un autre appareil.",
  "error.session.ended": "Ta session est terminée. Connecte-toi à nouveau.",
  "error.session.unproven": 
    "Vilicus te redemande ta clé d’accès. Ouvre Vilicus dans un autre onglet pour la donner, puis reviens et réessaie. Ce qui est sur cette page y reste.",
  "error.request.unsigned": "Ce navigateur n’a pas signé ce qu’il a envoyé. Reconnecte-toi.",
  "error.request.refused": "Vilicus n’a pas reconnu ce navigateur. Reconnecte-toi.",
  "error.request.replayed":
    "Ce navigateur et Vilicus ne savent plus où en était ta session. Cela arrive quand les données du navigateur viennent d’une sauvegarde. Reconnecte-toi.",
  "error.session.renewed": "Ta session a changé entre-temps. Rien n’a été fait. Réessaie.",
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
  "error.private_destination.host":
    "Ce n’est pas le nom d’un serveur. Écris un nom comme push.home.arpa, sans https:// et pas une adresse.",
  "error.private_destination.port": "Ce n’est pas un port. C’est un nombre de 1 à 65535.",
  "error.private_destination.range":
    "Ce n’est pas une plage d’un réseau de maison. Écris sa première adresse et sa longueur, comme 192.168.1.0/24. Elle est dans 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 ou fc00::/7.",
  "error.private_destination.too_many": "Il y a trop de serveurs dans la liste. Retires-en un qui ne sert plus.",
  "error.private_destination.unknown": "Ce serveur n’est plus dans la liste. Recharge la page.",
  "error.passphrase.too_long": "Ta phrase secrète est trop longue.",
  "error.passphrase.character": "Ta phrase secrète contient un caractère difficile à retaper. Retire-le.",
  "error.passphrase.combining_marks": "Une lettre de ta phrase secrète porte trop d’accents. Retires-en quelques-uns.",
  "error.passphrase.too_short":
    "Ta phrase secrète est trop courte. Laisse le hasard choisir\u202f: cinq mots tirés d’une liste, ou 16\u00a0caractères.",
  "error.passphrase.too_guessable":
    "Ta phrase secrète est trop facile à deviner. Laisse le hasard choisir\u202f: cinq mots tirés d’une liste, ou 16\u00a0caractères.",
} as const satisfies Translation<"fr", typeof en>;
