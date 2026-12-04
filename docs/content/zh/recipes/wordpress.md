+++
title = "WordPress 实用方案"
description = "使用社区维护的 rlorenzo/mago-wordpress 扩展检查 WordPress 项目。"
nav_order = 80
nav_section = "实用方案"
+++
# WordPress 实用方案

对于 WordPress,请使用社区维护的 [`rlorenzo/mago-wordpress`](https://github.com/rlorenzo/mago-wordpress) 扩展。它把 WordPress 编码标准(WPCS)移植到了 Mago:

- 覆盖 `WordPress` 标准中 Mago 自带规则未涉及的每个 sniff 的 linter 规则,其中许多带有与 phpcbf 相同的修复;
- `WordPress`、`WordPress-Extra` 和 `WordPress-Core` 三个预设,它们关闭了没有对应 WPCS sniff 的 Mago 规则,但保留了 `no-ffi` 等四条安全规则;
- 一个读取现有 `phpcs.xml` 的 `migrate` 命令。

它自己的规则会遵循现有的 `phpcs:ignore` 和 `phpcs:disable` 注释。Mago 核心规则不读取这些注释;`vendor/bin/mago-wordpress convert-comments --write` 会把它们改写为 `@mago-expect` 指令。以它的 [README](https://github.com/rlorenzo/mago-wordpress#readme) 和[文档](https://github.com/rlorenzo/mago-wordpress/tree/main/docs)为准,下面是简要步骤。

## 安装

```sh
composer require --dev carthage-software/mago rlorenzo/mago-wordpress
```

## 配置

在 `composer.json` 旁边创建 `mago.toml`,并继承与项目原先所用 phpcs 标准对应的预设。插件和主题通常使用 `WordPress-Extra`:

```toml
extends = "vendor/rlorenzo/mago-wordpress/wordpress-extra.mago.toml"
php-version = "8.2"

[source]
paths = ["wp-content/themes/my-theme", "wp-content/plugins/my-plugin"]
excludes = ["**/vendor/**", "**/node_modules/**"]
```

在插件或主题的仓库中,设置 `paths = ["."]`。另外两个预设是 `wordpress.mago.toml`(完整的 `WordPress` 标准)和 `wordpress-core.mago.toml`。

文本域、前缀和最低 WordPress 版本写在 `composer.json` 中:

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

已有 `phpcs.xml` 的项目可以跳过这两步:`vendor/bin/mago-wordpress migrate --write` 会根据它写出这些设置。没有这个配置块时,扩展会从 `phpcs.xml` 读取设置;一旦有了这个配置块,`phpcs.xml` 就会被忽略,所以请把需要的设置都写进去。

## 运行

使用 Composer 安装的 Mago 可执行文件,使其与扩展的协议版本一致:

```sh
vendor/bin/mago lint
```

phpcs 遇到警告也会失败;如需保持这一行为,请传入 `--minimum-fail-level warning`。

`mago lint` 不检查 `Generic.Classes.DuplicateClassName`,因为它需要同时看到所有文件;`mago analyze` 会以 `duplicate-definition` 报告它。

格式化时,请运行 `vendor/bin/mago-wordpress format`,而不是 `mago format`。它会先运行 `mago format`,再应用恢复 WordPress 括号内空格的修复,格式化器本身没有这方面的选项。

## 内置的 WordPress 设置

Mago 还有一个 `wordpress` [linter 集成](/tools/linter/integrations/)。你不需要启用它:扩展移植了它的规则,并且扩展的预设不会启用该集成。

请在[扩展的问题跟踪器](https://github.com/rlorenzo/mago-wordpress/issues)中报告 WordPress 特有的问题和需求。
