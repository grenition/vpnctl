# self-managed-vpn

`vpnctl` управляет сетью Xray по SSH. Администратор описывает узлы и правила в TOML, выдаёт доступ и публикует профиль для Happ. В режиме раздельной маршрутизации клиент отправляет российский трафик напрямую, а зарубежный — через входной и выходной узлы. Правила задают разрешённые назначения.

## Установка

Выполняйте команды из корня репозитория. Понадобятся Python 3.13 и `uv`. Для локального стенда нужен Mac с Apple Silicon и командой `limactl` (проверено на Lima 2.3.0).

```sh
uv sync --frozen
source .venv/bin/activate
vpnctl --version
ansible-galaxy role install -r ansible/requirements.yml -p .ansible/roles
ansible-galaxy collection install -r ansible/requirements.yml -p .ansible/collections
```

Если вы перенесли репозиторий вместе с `.venv/`, выполните `uv sync --frozen --reinstall` из нового каталога, чтобы обновить пути установленных команд.

## Первый запуск стенда

[lab/network.toml](lab/network.toml) описывает две VM, `entry-1` и `exit-1`. Команда `init` нужна один раз при создании сети. Для существующей сети используйте её каталог состояния.

```sh
vpnctl --network lab/network.toml init
vpnctl --network lab/network.toml plan
vpnctl --network lab/network.toml lab up
```

`lab up` проверяет SSH с Mac и связь между VM. Адреса узлов появятся в `.vpnctl/lab/connectivity.json`. Чтобы остановить VM этого проекта и сохранить состояние, выполните `vpnctl --network lab/network.toml lab down`.

## Маршруты и доступ

Чтобы развернуть VPN на этих VM, возьмите [пример с двумя маршрутами](lab/routed.example.toml). Он использует те же идентификаторы узлов и сети. Сохраните рабочую копию в закрытом каталоге состояния и поместите туда исполняемый файл Xray **26.11.9** для платформы контроллера. CLI вызывает его для проверки конфигураций до применения.

```sh
net=.vpnctl/network.toml
cp -n lab/routed.example.toml "$net"
mkdir -p .vpnctl/tools
install -m 0755 /путь/к/распакованному/xray .vpnctl/tools/xray
```

В рабочей копии замените три группы значений.

- В `connections.options` укажите доступную узлам TLS-цель REALITY и соответствующее ей имя сервера.
- В `policy` и `checks` замените два демонстрационных IP на адреса своих контрольных HTTP-сервисов. Каждый `url` должен возвращать JSON с полями из `expect`. В примере сервисы возвращают `{"site":"ru"}` и `{"site":"foreign"}`. Для проверки адреса выхода можно включить в `expect` поле с IP отправителя, который видит сервис.
- В `publication` укажите HTTPS-адрес, доступный контроллеру и Happ. Его имя должно вести на входной узел. Заранее установите на нём сертификат и ключ по указанным абсолютным путям. Для экспорта только в файлы удалите секцию `[publication]` и пропустите `access publish`.

```sh
vpnctl --network "$net" access issue
vpnctl --network "$net" apply
vpnctl --network "$net" check
vpnctl --network "$net" access list
vpnctl --network "$net" access export --access-index 1
vpnctl --network "$net" access publish --access-index 1
```

В версии 0.1.0 команда `plan` для конфигурации с клиентским подключением Xray выдаёт `adapter lacks exports: happ-json`. Команды `apply` и `access export` используют собственную проверку совместимости.

Каждый вызов `access issue` создаёт новый UUID. Если применение прервалось, исправьте причину и повторите `apply` с тем же каталогом состояния. Для существующего доступа выберите номер из `access list`.

## Подключение Happ

После `access publish` CLI укажет путь к закрытому JSON-файлу. Скопируйте значение поля `url` и добавьте его в Happ как подписку. Выберите профиль и подключите туннель. После изменения состава узлов обновите подписку и переподключитесь. Этот порядок проверен в Happ 6.4.0 для macOS, сборка 2611051059.

## Диагностика и восстановление

| Задача | Команда или файл |
| --- | --- |
| Проверить процесс Xray и каждый настроенный маршрут | `vpnctl --network "$net" check --timeout 45 --json`. Код 0 означает, что все проверки прошли. |
| Найти ревизию последнего применения | Поле `config_revision` в `.vpnctl/apply-result.json`. Сохраните идентификатор рабочего выпуска перед следующим применением. |
| Восстановить проверенный выпуск | `vpnctl --network "$net" rollback <config_revision>` |
| Возобновить обновление геобаз после отката | `vpnctl --network "$net" geodata resume` |

Храните резервную копию `.vpnctl/` в зашифрованном хранилище. Каталог содержит ключи узлов, выданные UUID, ссылки подписок и сохранённые выпуски. Git исключает его из репозитория. При переносе стенда учитывайте абсолютные пути к SSH-файлам в локальном состоянии.

[Архитектура и маршрутизация](docs/architecture.md) · [Эксплуатация и изменение состава сети](docs/operations.md)
