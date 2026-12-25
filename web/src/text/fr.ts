import type { en } from "./en.ts";
import type { Translation } from "./message.ts";

/** The texts in French. web/README.md says how they are written. */
export const fr = {
  "name": "Vilicus",
  "page.title": "{page:text} - Vilicus",
  "page.loading":
    "Chargement de Vilicus. Si rien d’autre n’apparaît, rechargez la page. Vilicus a besoin de JavaScript et d’un navigateur à jour.",
  "page.not_found": "Page introuvable",
  "not_found.explanation": "Il n’y a rien à cette adresse.",
  "not_found.home": "Aller à l’accueil",
  "instance.asking": "Un instant",
  "instance.asking.explanation": "La page attend la réponse de Vilicus.",
  "instance.not_set_up": "Configuration à terminer",
  "instance.not_set_up.explanation":
    "Cette instance de Vilicus n’a pas encore d’administrateur. La personne qui l’a installée doit terminer la configuration.",
  "instance.signed_out": "Aucune session ouverte",
  "instance.signed_out.explanation": "Vilicus fonctionne. Cette version ne permet pas encore de se connecter.",
  "instance.unreachable": "Vilicus ne répond pas",
  "instance.unreachable.explanation":
    "Vérifiez que cet appareil est sur le réseau du foyer et que le serveur est allumé.",
  "instance.unavailable": "Vilicus n’est pas disponible",
  "instance.failed": "Un problème est survenu",
  "instance.asks_again": {
    by: "seconds",
    cases: {
      one: "La page réessaie d’elle-même au bout de {seconds:number}\u00a0seconde.",
      many: "La page réessaie d’elle-même au bout de {seconds:number}\u00a0de secondes.",
      other: "La page réessaie d’elle-même au bout de {seconds:number}\u00a0secondes.",
    },
  },
  "action.again": "Réessayer",
  "action.again.busy": "Nouvel essai en cours",
  "error.retryable": "Vilicus n’a pas pu le faire pour le moment. Réessayez dans un instant.",
  "error.not_retryable": "Vilicus a refusé cette demande. Réessayer n’y changera rien.",
  "error.unknown_outcome": "Vilicus ne sait pas si l’action a été effectuée. Vérifiez avant de réessayer.",
  "error.gateway.bad_host": "Vilicus n’accepte pas l’adresse de cette page.",
  "error.gateway.not_found": "Vilicus n’a pas trouvé ce que cette page demande. Rechargez la page.",
  "error.gateway.method_not_allowed": "Vilicus n’accepte pas cette demande. Rechargez la page.",
  "error.gateway.query_refused": "Vilicus n’accepte pas cette demande. Rechargez la page.",
  "error.gateway.body_refused": "Vilicus n’accepte pas cette demande. Rechargez la page.",
  "error.gateway.body_invalid": "Vilicus n’a pas pu lire ce que cette page a envoyé. Rechargez la page.",
  "error.gateway.body_too_large": "C’est trop volumineux pour Vilicus.",
  "error.gateway.core_unavailable": "Il démarre, ou il est arrêté.",
  "error.gateway.outcome_unknown": "Vilicus ne sait pas si l’action a été effectuée. Vérifiez avant de réessayer.",
  "error.gateway.unexpected_reply":
    "Une erreur empêche Vilicus de répondre. Le journal du serveur en donne les détails.",
  "error.core.stopping": "Il s’arrête ou redémarre.",
  "error.core.busy": "Il a trop de demandes à traiter. Réessayez dans un instant.",
  "error.core.no_answer": "Vilicus ne sait pas si l’action a été effectuée. Vérifiez avant de réessayer.",
  "error.core.unsendable": "Vilicus ne peut pas envoyer sa réponse. Le journal du serveur en donne les détails.",
  "error.core.unsupported": "Cette version de Vilicus ne peut pas faire cela.",
  "error.passphrase.too_long": "Cette phrase secrète est trop longue.",
  "error.passphrase.character":
    "Cette phrase secrète contient un caractère que vous pourriez ne pas réussir à retaper. Retirez-le.",
  "error.passphrase.combining_marks":
    "Une lettre de cette phrase secrète porte trop d’accents. Retirez-en.",
  "error.passphrase.too_short": "Cette phrase secrète est trop courte.",
  "error.passphrase.too_guessable":
    "Cette phrase secrète est trop facile à deviner. Prenez cinq mots tirés au hasard, ou 16\u00a0caractères aléatoires.",
} as const satisfies Translation<"fr", typeof en>;
