# Руководство по оркестратору телеметрии легитимных программ

## 1. Краткое описание логики работы оркестратора

1. Тест-план задаёт программу или сценарий, папку входных файлов в Windows и лимит ожидания.
2. Перед каждым прогоном оркестратор на Linux восстанавливает выбранный снапшот Windows-VM и передаёт гостевой раннер через VMware Tools.
3. В Windows `clean_workload.py` готовит рабочую копию входных файлов. Гостевой раннер запускает сценарий, записывает маркеры начала и конца и собирает события SnTrace.
4. Linux-хост сохраняет трассу, метаданные и журналы. Из этих файлов экстракторы строят два CSV. В первом одна строка соответствует прогону, во втором — временному окну.

Новому пользователю проще начать с одного прогона `tar_extract` из `test_plan_example.json`. Если вам уже передали сохранённые трассы, начните с раздела 5.

## 2. Подготовка тестового стенда

Распакуйте оркестратор и Windows-VM прямо в папку `sns_lab`, рядом с архивами. См. [памятку «Начните отсюда»](НАЧНИТЕ_ОТСЮДА.md). Храните `.vmx`, виртуальные диски и файлы снапшотов вместе в распакованной папке VM.

### 2.1. Linux-хост

Перейдите в корень проекта, где находятся `README.md`, `configs/` и `src/`. При раскладке из памятки это `~/sns_lab/legit_orchestrator`. Для обработки сохранённых трасс нужен Python 3.10+. Для сбора новых трасс нужны также VMware Workstation и `vmrun`.

```bash
python3 --version
command -v vmrun
vmrun -T ws list
```

Пустой список от `vmrun -T ws list` допустим, если ни одна VM не запущена. Путь из `command -v vmrun` сверьте с полем `vmrun` в конфиге.

### 2.2. Windows-VM

1. В VMware Workstation выберите **File → Open** и откройте распакованный `.vmx`.
2. До включения проверьте настройки изоляции из памятки. В **Snapshot Manager** найдите снапшот `benign`.
3. В готовом образе проверьте VMware Tools, Python, Secret Net Studio со SnTrace и утилиту `sns_trace_marker.exe`. Пути к инструментам сценариев указаны в `C:\clean_tools\tools_manifest.json`. Для первого прогона используется `tar`.

Оркестратор сам передаёт в VM свои Python-скрипты. Из содержимого снапшота он берёт программы и входные файлы сценария.

### 2.3. Проверка и добавление входных файлов

#### Первый прогон из готового снапшота

Восстановите `benign`, включите VM и выполните в PowerShell проверку папки из `test_plan_example.json`.

```powershell
$inputDir = 'C:\Users\admin_ansible\Documents\snapshot_payload_100x30'
Test-Path -LiteralPath $inputDir -PathType Container
```

Если проверка вернула `True` и в папке есть минимум 25 подходящих файлов, переходите к разделу 3 и укажите `benign` в `clean_snapshot`. Сценарий `tar_extract` сам подготовит архив из входных файлов и соберёт телеметрию распаковки.

#### Свой набор файлов

1. Восстановите `benign` и включите VM. На Linux соберите обычные тестовые файлы в одну папку. Для примера `tar_extract` нужно минимум 25 файлов, до 8 МиБ каждый и до 64 МиБ суммарно для отобранного набора. Укажите свою папку в `input_dir` и упакуйте её в ZIP.

   ```bash
   input_dir="$HOME/legit-input"
   archive=$(mktemp --suffix=.zip)
   python3 -m zipfile -c "$archive" "$input_dir"
   ```

2. При запущенной VM передайте ZIP через VMware Tools. В том же терминале Linux подставьте свой `.vmx` и пользователя Windows. Пароль вводится скрыто.

   ```bash
   vmx="$HOME/sns_lab/Win10-LTSC2021x64/Win10-LTSC2021x64.vmx"
   guest_user="admin_ansible"
   read -rsp 'Пароль гостевой Windows: ' guest_password
   printf '\n'
   vmrun -T ws -gu "$guest_user" -gp "$guest_password" copyFileFromHostToGuest \
     "$vmx" "$archive" 'C:\Users\Public\Documents\legit-input.zip'
   unset guest_password
   ```

3. Внутри Windows распакуйте ZIP и проверьте количество подходящих по размеру файлов. Если каталог назначения уже используется другой нагрузкой, выберите новое имя и впишите его в тест-план.

   ```powershell
   $inputDir = 'C:\Users\Public\Documents\legit-input'
   Expand-Archive -LiteralPath 'C:\Users\Public\Documents\legit-input.zip' -DestinationPath $inputDir
   (Get-ChildItem -LiteralPath $inputDir -Recurse -File | Where-Object { $_.Length -le 8MB }).Count
   ```

4. Создайте снапшот после распаковки, например `benign_with_inputs`. При каждом прогоне VM возвращается к снапшоту из `clean_snapshot`, поэтому укажите `benign_with_inputs` в конфиге. Путь `C:\Users\Public\Documents\legit-input` укажите в копии тест-плана по разделу 3.2.

## 3. Настройка конфигурационных файлов

### 3.1. Файл `configs/vmware_config_a.json`

| Ключ | Что проверить |
|---|---|
| `vmx_path` | Абсолютный путь к распакованному `.vmx` на Linux. |
| `clean_snapshot` | Точное имя снапшота в VMware. Для предоставленного легитимного стенда замените `Snapshot 27` на `benign`. Если подготовили отдельный снапшот со своими входными файлами, укажите его имя. |
| `vmrun` | Путь к утилите, который показывает `command -v vmrun`. |
| `guest_user` | Имя учётной записи Windows, используемой для VMware Tools. |
| `guest_python`, `guest_runner_path`, `guest_runner_dir`, `guest_work_dir` | Пути внутри гостевой Windows. |
| `host_output_dir` | Абсолютный путь к каталогу результатов на Linux. Пример `/home/ivan/sns_lab/results_legit`. Оркестратор создаст каталог при работе. |
| `vm_label` | Имя папки VM внутри `host_output_dir`. Пример из конфига — `vm_a_5min`. |

`guest_work_dir` и `sntrace_log_dir` относятся к Windows. Для журналов `.etl` в конфиге указан `C:\ProgramData\Security Code\Secret Net Studio\Logs`. Выгруженные артефакты появляются в `host_output_dir` на Linux.

#### Пароль гостевой Windows

Из корня проекта подготовьте локальный `configs/.env` и откройте его в редакторе.

```bash
if [ ! -e configs/.env ]; then
    (umask 077; cp configs/.env.example configs/.env)
fi
chmod 600 configs/.env
nano configs/.env
```

Впишите пароль после `VMWARE_GUEST_PASSWORD=`. Если у пароля есть пробелы в начале или конце, заключите значение в кавычки. Оркестратор читает файл сам. Экспортированная переменная с тем же именем имеет приоритет. Git игнорирует `.env`.

#### Таймауты сбора

| Параметр | Значение в конфиге | Назначение |
|---|---:|---|
| `ready_timeout` | 1650 с | Срок ожидания `READY_FOR_PULL`, включая наблюдение и подготовку трассы. Он учитывает планы с `duration_sec=900`. |
| `tracerpt_timeout` | 300 с | Предел преобразования ETL в XML внутри срока ожидания готовности. |
| `artifact_pull_timeout` | 300 с | Отдельный общий срок выгрузки всех файлов через VMware Tools, включая повторы. |

При трёх ошибках связи подряд или истечении срока хост переходит к остановке VM. Уже полученные файлы сохраняются. Стадия таймаута указывается в `batch_manifest.json`, поле `timeout_stage`.

### 3.2. Файл тест-плана

Для первого прогона используйте [test_plan_example.json](test_plans/test_plan_example.json). Это JSON-массив с одной записью `tar_extract`.

Для серий доступны два плана с повторными прогонами.

- 390 записей, 21 сценарий. [test_plan_benign_v5_repeated.json](test_plans/test_plan_benign_v5_repeated.json)
- 235 записей, 22 сценария. [test_plan_benign_v7_full.json](test_plans/test_plan_benign_v7_full.json)

У всех трёх файлов разные `sample_id` и наборы параметров нагрузки. Некоторые сценарии встречаются в нескольких планах с разными параметрами.

| Поле | Назначение |
|---|---|
| `sample_id` | Идентификатор нагрузки. Отдельное выполнение получает свой `run_id`. |
| `label` | Класс наблюдения. Для этой выборки указывается `benign`. |
| `workload.scenario` | Легитимный сценарий, который готовит `clean_workload.py`. |
| `workload.source_root` или `detonation_cwd` | Папка входных файлов в Windows. Оркестратор использует `workload.source_root`, если он задан. В проверочном плане используется `detonation_cwd`. |
| `workload.selection` | Ограничения отбора файлов, например их количество и общий размер. |
| `duration_sec` | Верхняя граница ожидания главного процесса в секундах. |

Для своего набора сделайте копию примера. Выполняйте команды из корня проекта.

```bash
cp test_plans/test_plan_example.json test_plans/test_plan_local.json
nano test_plans/test_plan_local.json
```

Задайте свой `sample_id`, обновите `name` и впишите путь к распакованным входным файлам в `detonation_cwd`. В строке JSON обратные косые черты удваиваются.

```json
"detonation_cwd": "C:\\Users\\Public\\Documents\\legit-input"
```

Проверьте параметры `workload.selection`, если в вашей папке другой набор файлов. При запуске укажите `test_plans/test_plan_local.json`.

### 3.3. Снапшоты и серии наблюдений

| Проект | Снапшоты стенда |
|---|---|
| `legit_orchestrator` | `benign` для легитимных нагрузок. |
| `ransomware_orchestrator` | `ransomware_snap18`, `ransomware_snap19`, `ransomware_snap21`, `ransomware_snap23`. |

Точные различия между снапшотами группы `ransomware` не задокументированы. Поведение одного образца и полученная телеметрия могут различаться между снапшотами. Сохраняйте имя снапшота вместе с результатами каждой серии.

## 4. Пошаговый запуск оркестратора

После проверки файлов в Windows или создания нового снапшота завершите работу гостевой системы. Оркестратор сам включит VM для прогона.

1. Проверьте конфиг и тест-план из корня `legit_orchestrator`. Для своего набора замените значение `plan` на `test_plans/test_plan_local.json`.

   ```bash
   plan=test_plans/test_plan_example.json
   python3 -m json.tool configs/vmware_config_a.json >/dev/null &&
   python3 -m json.tool "$plan" >/dev/null &&
   python3 src/host_orchestrator_poc.py --smoke --config configs/vmware_config_a.json
   ```

   В выводе `--smoke` проверьте, что `.vmx` найден, снапшот доступен и в каталог результатов можно писать. Эта проверка выполняется без включения VM.

2. Запустите выбранный план в том же терминале.

   ```bash
   ./run_a.sh "$plan"
   ```

3. Проверьте пути из вывода. Журнал хоста находится в `logs/`, общий отчёт по серии — в `<host_output_dir>/batch_manifest.json`. Трасса, метаданные и гостевые журналы сохраняются в отдельной папке каждого прогона.

   ```text
   <host_output_dir>/<vm_label>/<sample_id>/<run_id>/
   ├── metadata.json
   ├── workload_manifest.json
   ├── READY_FOR_PULL.json
   ├── smoke_test.json
   ├── guest_runner.log
   └── trace/
       ├── markers.jsonl
       └── <sample_id>_events.txt
   ```

   Для таймаута или неожиданного кода возврата начните с `metadata.json` и `guest_runner.log`. Допустимые коды сценария записываются в `accepted_exit_codes`.

## 5. Формирование и очистка датасета

### 5.1. Конвертация и извлечение признаков

Для формирования датасета нужны папки прогонов целиком, с `metadata.json` и каталогом `trace/`. Поддерживаются и старые выгрузки, в которых `trace/` находится прямо внутри папки `sample_id`.

Выполняйте команды из корня `legit_orchestrator`. Из конфига подставьте `host_output_dir` в `results` и `vm_label` в `vm`. В этих папках лежат исходные трассы. Оба датасета и отчёт качества сохраняются в `features/` рядом с `README.md`.

```bash
results="$HOME/sns_lab/results_legit"
vm="vm_a_5min"
output="$PWD/features"
mkdir -p "$output"
```

Обычно `*_events.txt` уже есть в `trace/`. Оркестратор сохраняет TXT и удаляет XML после проверки результата. Если сохранился только XML, преобразуйте его. Параметр `--keep-xml` сохраняет исходный файл.

```bash
python3 src/xml_to_txt.py --root "$results" --only "$vm" --keep-xml
```

По желанию сохраните отчёт качества прогонов для диагностики.

```bash
python3 src/check_run_quality.py "$results/$vm" --json "$output/quality.json"
```

Из готовых TXT сформируйте оба CSV.

```bash
python3 src/extract_features_5_.py --root "$results" --csv "$output/dataset_features.csv"
python3 src/extract_features_windowed.py "$results/$vm" \
    --window-sec 1 --step-sec 0.5 --jobs 2 --csv "$output/dataset_features_windows.csv"
```

| Файл | Что в нём |
|---|---|
| `dataset_features.csv` | Одна строка на прогон. Экстрактор обходит все папки VM внутри `$results`. |
| `dataset_features_windows.csv` | Одна строка на окно. Экстрактор обрабатывает одну папку VM `"$results/$vm"`. |
| `dataset_features_windows_summary.csv` | Сводка оконного экстрактора по каждому прогону. |

### 5.2. Валидация, очистка и длительность

Оба CSV содержат `trace_validity`, `is_valid`, `validity_reasons` и `runtime_comment`. Окна наследуют диагностику прогона. Проверки отдельного окна могут добавить причины. Пустое окно допустимо. Строки с предупреждениями и ошибками остаются в CSV по умолчанию. Опция `--drop-invalid` фильтрует окна по существующим QA-флагам `beyond_runtime`, `write_mismatch` и `bytes_mismatch`.

`duration_sec` задаёт лимит ожидания главного процесса. `runtime_sec` показывает фактическое время между `start_ts` и `stop_ts`. Время наблюдения за дочерними процессами, если оно потребовалось, входит в этот интервал. `runtime_comment` поясняет, когда и по какой причине завершился прогон. Конвертация и выгрузка происходят после `stop_ts`.

1. Откройте `dataset_features.csv` и разберите `validity_reasons` у невалидных строк (`is_valid=0`) и строк с предупреждениями (`trace_validity=SUSPICIOUS`). Если у `sample_id` есть другие корректные прогоны, сохраните их.
2. При подготовке обучающей выборки исключите строки с `is_valid=0` и подтверждённые технические дубликаты. Повторные прогоны имеют собственный `run_id`. Если нужны только непустые окна, одинаково примените `--drop-empty-windows` к обеим выборкам.
3. Сохраните исходные CSV для сверки. Используйте `label` как целевую переменную. Идентификаторы, пути, имена сценариев и диагностические колонки храните отдельно от признаков модели.

### 5.3. Объединение двух выборок

В обоих проектах используются одинаковые агрегированный и оконный экстракторы. Перед объединением пересчитайте оба набора из сохранённых TXT с одинаковыми параметрами окон. Соединяйте агрегированные таблицы друг с другом, а оконные таблицы друг с другом.

По умолчанию ширина окна составляет 1 с, шаг — 0,5 с, пауза между частями серии записей — 0,5 с, а учёт событий после маркера конца — до 1 с. Значения из старых оконных CSV могут отличаться. При разбиении на обучение и тест держите все окна и повторные прогоны одного `sample_id` в одной части.

## 6. Частые проблемы и диагностика

| Симптом | Где смотреть |
|---|---|
| VMware не находит `benign` | Проверьте имя снапшота в импортированной VM и значения `vmx_path` и `clean_snapshot`. |
| Пароль гостя отсутствует | Проверьте `VMWARE_GUEST_PASSWORD` в `configs/.env` и в окружении. |
| Сценарий не находит инструмент или входные файлы | Сверьте пути внутри Windows в `tools_manifest.json`, `workload` и `detonation_cwd`. Проверьте `guest_runner.log`. |
| Выгрузка прервалась или отсутствует TXT | Откройте `batch_manifest.json`, `smoke_test.json` и журнал. Если сохранился XML, проверьте результат отдельной конвертации. |
| В CSV меньше окон, чем ожидалось | Сверьте маркер конца, `runtime_comment` и `dataset_features_windows_summary.csv`. Проверьте использованные параметры окон. |

Для `check_orphan_pids.py` и `debug_events_parse.py` передавайте конкретную папку прогона с каталогом `trace/`. Исторические CSV и материалы анализа находятся в `notebooks/`.
