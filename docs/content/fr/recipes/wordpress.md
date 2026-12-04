+++
title = "Recette WordPress"
description = "Vérifier un projet WordPress avec l'extension communautaire rlorenzo/mago-wordpress."
nav_order = 80
nav_section = "Recettes"
+++
# Recette WordPress

Pour WordPress, utilisez l'extension communautaire [`rlorenzo/mago-wordpress`](https://github.com/rlorenzo/mago-wordpress). Elle porte les WordPress Coding Standards (WPCS) vers Mago :

- des règles de linter pour chaque sniff du standard `WordPress` que les règles de Mago ne couvrent pas, dont beaucoup avec les corrections de phpcbf ;
- des préréglages pour `WordPress`, `WordPress-Extra` et `WordPress-Core` qui désactivent les règles de Mago qu'aucun sniff WPCS n'applique, sauf quatre règles de sécurité comme `no-ffi` ;
- une commande `migrate` qui lit un `phpcs.xml` existant.

Ses règles respectent les commentaires `phpcs:ignore` et `phpcs:disable` existants. Les règles de base de Mago ne les lisent pas ; `vendor/bin/mago-wordpress convert-comments --write` les réécrit en pragmas `@mago-expect`. Son [README](https://github.com/rlorenzo/mago-wordpress#readme) et sa [documentation](https://github.com/rlorenzo/mago-wordpress/tree/main/docs) font référence ; les étapes ci-dessous en sont la version courte.

## Installation

```sh
composer require --dev carthage-software/mago rlorenzo/mago-wordpress
```

## Configuration

Créez `mago.toml` à côté de `composer.json` et étendez le préréglage du standard phpcs que le projet utilisait. `WordPress-Extra` est le plus courant pour les plugins et les thèmes :

```toml
extends = "vendor/rlorenzo/mago-wordpress/wordpress-extra.mago.toml"
php-version = "8.2"

[source]
paths = ["wp-content/themes/my-theme", "wp-content/plugins/my-plugin"]
excludes = ["**/vendor/**", "**/node_modules/**"]
```

Dans le dépôt d'un plugin ou d'un thème, indiquez `paths = ["."]`. Les autres préréglages sont `wordpress.mago.toml` (le standard `WordPress` complet) et `wordpress-core.mago.toml`.

Les domaines de traduction, les préfixes et la version minimale de WordPress vont dans `composer.json` :

```json
{
  "extra": {
    "mago-wordpress": {
      "text-domains": ["my-plugin"],
      "prefixes": ["myplugin"],
      "minimum-wp-version": "6.4"
    }
  }
}
```

Un projet qui a un `phpcs.xml` peut sauter ces deux étapes : `vendor/bin/mago-wordpress migrate --write` les écrit à partir de celui-ci. Sans ce bloc, l'extension lit ses réglages dans `phpcs.xml` ; dès que le bloc existe, `phpcs.xml` est ignoré, donc mettez-y tous les réglages nécessaires.

## Exécution

Utilisez le binaire Mago installé par Composer, pour qu'il corresponde à la version du protocole de l'extension :

```sh
vendor/bin/mago lint
```

phpcs échoue aussi sur les avertissements ; passez `--minimum-fail-level warning` pour garder ce comportement.

`mago lint` ne vérifie pas `Generic.Classes.DuplicateClassName`, qui a besoin de tous les fichiers à la fois ; `mago analyze` le signale sous `duplicate-definition`.

Pour formater, lancez `vendor/bin/mago-wordpress format` plutôt que `mago format`. Cette commande lance `mago format`, puis les corrections qui rétablissent les espaces de WordPress à l'intérieur des parenthèses, pour lesquelles le formateur n'a pas d'option.

## Réglages WordPress intégrés

Mago a aussi une [intégration de linter](/tools/linter/integrations/) `wordpress`. Vous n'avez pas besoin de l'activer : l'extension porte ses règles, et ses préréglages laissent l'intégration désactivée.

Signalez les problèmes et demandes propres à WordPress dans le [suivi de tickets de l'extension](https://github.com/rlorenzo/mago-wordpress/issues).
