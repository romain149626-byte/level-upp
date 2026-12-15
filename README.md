# LEVEL UP

Application privée de défis entre trois amis. Node.js + Express, PostgreSQL, interface en HTML/JS (aucune étape de build).

## Ce qui est inclus

- Inscription et connexion (identifiant, adresse e-mail, mot de passe haché avec bcrypt)
- Un groupe de 3 membres maximum : le premier crée le groupe et reçoit un code, les deux autres le rejoignent avec ce code
- Défis avec titre, message, destinataire, jour limite et case « Prévenir par e-mail »
- Onglet « Défis envoyés », notifications avec compteur, validation des défis reçus
- E-mails envoyés quand la case est cochée (au destinataire à l’envoi, à l’expéditeur quand le défi est terminé)

## Mettre en ligne sur Render

1. Crée un dépôt GitHub et envoie-y le contenu de ce dossier.
2. Sur render.com : **New → Blueprint**, choisis ton dépôt. Render lit `render.yaml` et crée le site et la base PostgreSQL.
3. Render te demande deux valeurs : `BREVO_API_KEY` et `MAIL_FROM` (voir plus bas). Tu peux les laisser vides au début : l’app marche, seuls les e-mails ne partent pas.
4. Une fois déployé, ouvre l’adresse du site, crée ton compte, puis **Créer un groupe**. Donne le code à tes deux amis.

## Activer les e-mails (Brevo, gratuit)

On passe par l’API HTTP de Brevo plutôt que par SMTP, plus fiable sur Render.

1. Crée un compte sur brevo.com.
2. **Expéditeurs** : ajoute ton adresse e-mail comme expéditeur et valide-la avec le lien reçu.
3. **SMTP et API → Clés API** : crée une clé.
4. Dans Render, onglet **Environment** du site : `BREVO_API_KEY` = la clé, `MAIL_FROM` = l’adresse validée. Render redéploie tout seul.

## Lancer en local

```
npm install
DATABASE_URL=postgres://user:mdp@localhost:5432/levelup npm start
```

Puis ouvre http://localhost:3000. Voir `.env.example` pour la liste des variables.

## À savoir

- Plan gratuit de Render : le site s’endort après un moment sans visite (premier chargement lent), et la base gratuite a une durée de vie limitée. Vérifie les conditions actuelles avant de t’y fier.
- Les photos de profil et les images de défis ne sont pas gérées : il faudra un stockage en ligne si tu les veux plus tard.
