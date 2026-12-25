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
    "Vilicus n’a pas encore d’administrateur. La personne qui l’a installé doit terminer la configuration.",
  "instance.signed_out": "Aucune session ouverte",
  "instance.signed_out.explanation": "Vilicus fonctionne, mais tu ne peux pas encore te connecter avec cette version.",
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
  "content.asking": "En attente du contenu.",
  "content.frame": "Contenu venu de l’extérieur du foyer",
  "content.stranger": "Une personne extérieure au foyer a écrit ce qui est dans ce cadre. Rien de ce qu’il contient ne vient de Vilicus.",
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
  "error.gateway.not_found": "Vilicus n’a pas trouvé ce qu’il fallait pour cette page. Recharge-la.",
  "error.gateway.method_not_allowed": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.query_refused": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_refused": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_invalid":
    "Vilicus n’a pas pu lire ce que cette page a envoyé. Copie ce que tu as écrit, puis recharge la page.",
  "error.gateway.body_too_large": "C’est trop volumineux pour Vilicus. Essaie avec moins de contenu.",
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
  "error.passphrase.too_long": "Ta phrase secrète est trop longue.",
  "error.passphrase.character": "Ta phrase secrète contient un caractère difficile à retaper. Retire-le.",
  "error.passphrase.combining_marks": "Une lettre de ta phrase secrète porte trop d’accents. Retires-en quelques-uns.",
  "error.passphrase.too_short":
    "Ta phrase secrète est trop courte. Laisse le hasard choisir\u202f: cinq mots tirés d’une liste, ou 16\u00a0caractères.",
  "error.passphrase.too_guessable":
    "Ta phrase secrète est trop facile à deviner. Laisse le hasard choisir\u202f: cinq mots tirés d’une liste, ou 16\u00a0caractères.",
} as const satisfies Translation<"fr", typeof en>;
