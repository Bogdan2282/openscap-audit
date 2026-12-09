# openscap-audit

Цей репозиторій містить реалізацію аудиту OpenSCAP та окремий механізм підготовки й застосування коригувань на Ubuntu 24.04 і Debian 12.

## Структура коригування

- `openscap_audit.yml` — без змін запускає наявний аудит підрозділу 3.3.
- `playbooks/openscap_remediate.yml` — етап генерації та підготовки.
- `playbooks/openscap_apply.yml` — окремий етап перевірки або застосування.
- `roles/openscap_remediate/` — пошук останнього звіту, аналіз ARF/OVAL, генерація XCCDF-фікса та безпечне застосування.
- `roles/openscap_remediate/filter_plugins/openscap_report.py` — локальний XML/YAML-аналітичний фільтр. Окремого Python-скрипта для OVAL-коригування немає.
- `tests/` — автоматичні перевірки XML namespace, вибору TestResult, OVAL-результатів і YAML.

## Зберігання звітів

Поточний аудит залишає звіти на цільовому вузлі:

```text
/var/log/openscap/<hostname>/<timestamp>/xccdf/report.arf.xml
/var/log/openscap/<hostname>/<timestamp>/oval/results.xml
```

Роль коригування використує каталог із найбільшим часом модифікації серед каталогів цього цільового вузла. У межах ARF вибирається єдиний актуальний `TestResult`, що відповідає:

- профілю `profile_id`;
- імені inventory-host;
- імені хоста або FQDN із фактичного звіту.

Якщо кілька `TestResult` відповідають цільовому вузлу й профілю, роль вибирає один із найбільш пізнім `end-time`.

Згенеровані плейбуки зберігаються окремо:

```text
/var/lib/openscap/remediations/<hostname>/<timestamp>/config_remediation.yml
/var/lib/openscap/remediations/<hostname>/<timestamp>/config_remediation_tasks.yml
```

## Етап 1: генерація

Запуск у AWX:

```text
Playbook: playbooks/openscap_remediate.yml
Inventory: наявний inventory AWX
Credentials: SSH credential із privilege escalation
Extra vars: {} або profile_id=<інший профіль>
```

Роль:

1. знаходить останній каталог звітів для поточного inventory-host;
2. перевіряє ARF і OVAL XML;
3. вибирає відповідний `TestResult`;
4. запускає:

```text
oscap xccdf generate fix --fix-type ansible --result-id TEST_RESULT_ID --output config_remediation.yml ARF_REPORT.xml
```

5. перевіряє YAML і виконує `ansible-playbook --syntax-check`;
6. для OVAL лише рахує визначення зі статусом `true`;
7. не запускає `apt` під час генерації.

Команди генерації, сумарна кількість `fail`-правил та шляхи до отриманих файлів доступні в журналі Job і AWX artifacts.

## Етап 2: передавання перевіреного плейбука до AWX

AWX не може автоматично виконати довільний YAML-файл, створений попереднім Job, оскільки Execution Environment отримує файли із синхронізованого SCM-проєкту.

Для технічно безпечного процесу адміністратор має вручну:

1. завантажити `config_remediation.yml` і `config_remediation_tasks.yml` із артефактів Job;
2. переглянути зміст і підтвердити, що зміни допустимі;
3. помістити перевірений task-файл у синхронізований SCM-каталог, наприклад:

```text
reviewed_remediations/<hostname>/config_remediation_tasks.yml
```

4. не виконувати автоматичний commit/push із Ansible або AWX;
5. зробити звичайний review і commit у Git самостійно;
6. оновити або синхронізувати Project у AWX.

Автоматичний Git commit/push не реалізовано.

## Етап 3: перевірка без зміни сервера

Створіть окремий Job Template:

```text
Playbook: playbooks/openscap_apply.yml
Extra vars:
  remediation_apply_enabled: true
  remediation_check_mode: true
  oval_apply_enabled: false
  xccdf_apply_tasks_file: reviewed_remediations/<hostname>/config_remediation_tasks.yml
```

При `remediation_apply_enabled: true` і `remediation_check_mode: true` перевірений XCCDF task-файл виконується у check mode, а модуль APT у check mode. Повне прогнозування змін не гарантовано.

## Етап 4: реальне застосування

Реальне застосування вимагає окремого підтвердження та явних extra vars:

```text
remediation_apply_enabled: true
remediation_check_mode: false
oval_apply_enabled: true
xccdf_apply_tasks_file: reviewed_remediations/<hostname>/config_remediation_tasks.yml
```

Усі значення за замовчуванням:

- `remediation_apply_enabled: false`;
- `remediation_check_mode: true`;
- `oval_apply_enabled: false`.

OVAL-оновлення не запускається під час генерації. Під час явного Apply Job модуль APT виконується лише якщо у фінальному OVAL-звіті є хоча б одне визначення зі статусом `true`, а `oval_apply_enabled` увімкнено.

APT виконує загальне оновлення встановлених пакетів:

```yaml
- name: Update APT package cache
  ansible.builtin.apt:
    update_cache: true
    cache_valid_time: 0

- name: Upgrade installed packages
  ansible.builtin.apt:
    upgrade: yes
```

`autoremove` не виконується. Наявність OVAL-визначення зі статусом `true` не доводить, що потрібне конкретне оновлення або що його вже наявне в APT.

## Після застосування

1. перегляньте журнал AWX Job;
2. запустіть окремо повторний playbook аудиту;
3. порівняйте новий ARF і OVAL зі попередніми каталогами;
4. не вважайте зміни успішними до повторної перевірки.

## Тестування

```text
python -m unittest discover -s tests -v
```

Тести використовують лише синтетичні XML-файли. Реальні сервери, пакети та звіти під час тестування не змінюються.