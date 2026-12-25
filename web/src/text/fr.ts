import type { en } from "./en.ts";
import type { Translation } from "./message.ts";

/** The texts in French. web/README.md says how they are written. */
export const fr = {
  "name": "Vilicus",
  "page.title": "{page:text} - Vilicus",
  "page.loading":
    "Vilicus se charge. Si cette page ne change pas, rechargez-la. Il faut JavaScript et un navigateur à jour.",
  "page.not_found": "Page introuvable",
  "not_found.explanation": "Il n’y a rien à cette adresse.",
  "not_found.home": "Aller à l’accueil",
  "instance.asking": "Un instant",
  "instance.asking.explanation": "En attente d’une réponse de Vilicus.",
  "instance.not_set_up": "La configuration n’est pas terminée",
  "instance.not_set_up.explanation":
    "Vilicus n’a pas encore d’administrateur. La personne qui l’a installé doit terminer la configuration.",
  "instance.signed_out": "Aucune session ouverte",
  "instance.signed_out.explanation": "Vilicus fonctionne. Cette version ne permet pas encore de se connecter.",
  "instance.unreachable": "Vilicus ne répond pas",
  "instance.unreachable.explanation":
    "Vérifiez que cet appareil est connecté au réseau de la maison et que le serveur est allumé.",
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
  "action.again": "Réessayer",
  "action.again.busy": "Nouvel essai en cours",
  "error.retryable": "Vilicus n’a pas pu répondre à votre demande. Réessayez dans un instant.",
  "error.not_retryable": "Vilicus a refusé cette demande. Il est inutile de réessayer.",
  "error.unknown_outcome":
    "Vilicus ne sait pas si votre demande a abouti. Regardez d’abord si c’est fait\u202f: recommencer pourrait le faire deux fois.",
  "error.gateway.bad_host":
    "Vilicus ne répond pas à cette adresse. Utilisez celle que vous a donnée la personne qui l’a installé.",
  "error.gateway.not_found": "Vilicus n’a pas trouvé ce qu’il fallait pour cette page. Rechargez-la.",
  "error.gateway.method_not_allowed": "Vilicus a refusé cette demande. Rechargez la page.",
  "error.gateway.query_refused": "Vilicus a refusé cette demande. Rechargez la page.",
  "error.gateway.body_refused": "Vilicus a refusé cette demande. Rechargez la page.",
  "error.gateway.body_invalid":
    "Vilicus n’a pas pu lire ce que cette page a envoyé. Copiez ce que vous avez saisi, puis rechargez la page.",
  "error.gateway.body_too_large": "C’est trop volumineux pour Vilicus. Essayez avec moins de contenu.",
  "error.gateway.core_unavailable": "Vilicus est en train de démarrer, ou il est arrêté.",
  "error.gateway.outcome_unknown":
    "Vilicus ne sait pas si votre demande a abouti. Regardez d’abord si c’est fait\u202f: recommencer pourrait le faire deux fois.",
  "error.gateway.unexpected_reply":
    "Une erreur empêche Vilicus de répondre. Prévenez la personne qui s’occupe du serveur\u202f: le journal en donne les détails.",
  "error.core.stopping": "Vilicus est en train de s’arrêter ou de redémarrer.",
  "error.core.busy": "Vilicus a trop de demandes en cours. Réessayez dans un instant.",
  "error.core.no_answer":
    "Vilicus ne sait pas si votre demande a abouti. Regardez d’abord si c’est fait\u202f: recommencer pourrait le faire deux fois.",
  "error.core.unsendable":
    "Une erreur empêche Vilicus de répondre. Prévenez la personne qui s’occupe du serveur\u202f: le journal en donne les détails.",
  "error.core.unsupported": "Cette version de Vilicus ne permet pas cette action.",
  "error.passphrase.too_long": "Cette phrase secrète est trop longue.",
  "error.passphrase.character": "Cette phrase secrète contient un caractère difficile à saisir de nouveau. Retirez-le.",
  "error.passphrase.combining_marks":
    "Une lettre de cette phrase secrète porte trop d’accents. Retirez-en quelques-uns.",
  "error.passphrase.too_short":
    "Cette phrase secrète est trop courte. Prenez cinq mots tirés au hasard, ou 16\u00a0caractères aléatoires.",
  "error.passphrase.too_guessable":
    "Cette phrase secrète est trop facile à deviner. Laissez le hasard choisir\u202f: cinq mots tirés d’une liste, ou 16\u00a0caractères.",
} as const satisfies Translation<"fr", typeof en>;
