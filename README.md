<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./.github/assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./.github/assets/banner-light.svg">
  <img alt="Лазарь v8.2 — оффлайн-восстановление удалённых файлов" src="./.github/assets/banner-dark.svg" width="100%">
</picture>

<p>
  <a href="https://github.com/0ch00mexe/lazarus/releases/latest"><strong>Скачать v8.2 (Releases)</strong></a>
  &nbsp;·&nbsp;
  <a href="#features">Возможности</a>
  &nbsp;·&nbsp;
  <a href="#sorting">Сортировка</a>
  &nbsp;·&nbsp;
  <a href="#formats">Форматы</a>
  &nbsp;·&nbsp;
  <a href="#safety">Безопасность</a>
  &nbsp;·&nbsp;
  <a href="#dev">Разработка</a>
</p>

</div>

```text
project   Лазарь (Lazarus) v8.2
mode      100% offline / local-first / read-only
targets   NTFS, USB, SD, HDD/SSD, Android MTP/WPD, iPhone backups
os        Windows 10/11, Linux, macOS
```

Автономная настольная программа для восстановления случайно удалённых фото, видео, документов и кэша мессенджеров с дисков, флешек, SD-карт и телефонов. Работает строго локально, без сети и облачных сервисов.

<a id="download"></a>
### `// загрузка`

Готовые автономные сборки находятся в [Releases](https://github.com/0ch00mexe/lazarus/releases/latest) — установка Python не требуется.

| Система | Файл в Releases | Запуск |
| :--- | :--- | :--- |
| **Windows 10 / 11** | `Lazarus_v8_Windows.exe` | Запустите файл. Для дисков ПК, флешек и авто-сброса USB нужны права администратора (кнопка перезапуска есть в верхней панели). |
| **macOS** | `Lazarus_v8_macOS.zip` | Распакуйте архив и откройте `Lazarus_v8_macOS.app`. |
| **Linux** | `Lazarus_v8_Linux` | `chmod +x Lazarus_v8_Linux && ./Lazarus_v8_Linux`. Для Android MTP запускайте **без `sudo`**, для дисков и флешек `/dev/*` — `sudo ./Lazarus_v8_Linux`. |

<a id="features"></a>
### `// возможности`

**Интерфейс**
- Матовый монохромный интерфейс в двух темах: тёмная (`#131416`) и светлая (`#F7F7F8`), переключение кнопкой `◐` в верхней статусной панели.
- Два экрана без лишнего визуального шума: список носителей и рабочее пространство восстановления.

**Телефоны Android и копии iPhone**
- **Windows WPD (`ISequentialStream`)** — прямое чтение памяти телефона по USB без окон Проводника, мягкая ротация сессии, защита от сна USB и программный перезапуск зависшего устройства с правами администратора.
- **Linux MTP (GVFS D-Bus `gio` / `kio-fuse`)** — пакетное чтение папок и пакетное копирование по D-Bus без блокирующих вызовов FUSE, контроль зависаний с таймаутами, пропуск заблокированных подпапок и приоритет фото перед крупным видео.
- **Продолжение без дублей** — журнал чекпоинтов `.lazarus_v8_checkpoint.json` (совместим с `.lazarus_v5_checkpoint.json`) позволяет останавливать и продолжать сессию с того же места.

**Компьютер, флешки, SD-карты и HDD / SSD**
- **Этап 0 — Корзина Windows (`$Recycle.Bin`)** — восстановление удалённых файлов с оригинальными именами и датами из метаданных `$I`/`$R`.
- **Этап 1 — Парсер NTFS (`$MFT`)** — восстановление удалённых записей по таблице файловой системы, включая фрагментированные 4K-видео.
- **Этап 2 — Потоковый карвинг до 64 ГБ** — поиск фото, видео, документов и архивов напрямую по секторам без дробления видеопотоков на кадры.

<a id="sorting"></a>
### `// сортировка`

Найденные файлы автоматически распределяются по категориям и датам:

```text
Lazarus_Recovered/
├── Фото с камеры/
│   └── 2026-04/          ← оригинальные фото с камеры (EXIF / DCIM / IMG_*)
├── Скриншоты/            ← снимки экрана отдельно от фотографий
├── Картинки/             ← сохранённые изображения и веб-графика
├── Мессенджеры/
│   ├── Telegram/         ← фото, видео и медиа из кэша Telegram
│   ├── WhatsApp/
│   ├── VK/
│   └── Viber/
├── Записи экрана/        ← скринкасты и записи экрана телефона
├── Видео с камеры/       ← видео с камеры по годам и месяцам
├── Видео и ролики/       ← сохранённые ролики и клипы
├── Документы/            ← PDF, Word, Excel, PowerPoint, RTF, TXT
├── Архивы/               ← ZIP, RAR, 7Z, TAR, GZ
├── Аудио/                ← MP3, WAV, M4A, FLAC, OGG
└── Отчёт_восстановления.txt
```

<a id="formats"></a>
### `// форматы`

| Категория | Расширения |
| :--- | :--- |
| **Фото и RAW** | `JPG`, `JPEG`, `PNG`, `HEIC`, `HEIF`, `WEBP`, `GIF`, `BMP`, `CR2`, `NEF`, `DNG`, `ARW` |
| **Видео (до 64 ГБ)** | `MP4`, `MOV`, `M4V`, `3GP`, `AVI`, `MKV`, `WEBM`, `MTS`, `M2TS` |
| **Документы** | `PDF`, `DOCX`, `XLSX`, `PPTX`, `DOC`, `XLS`, `PPT`, `ODT`, `RTF`, `TXT` |
| **Архивы** | `ZIP`, `RAR`, `7Z`, `TAR`, `GZ` |
| **Аудио** | `MP3`, `WAV`, `M4A`, `FLAC`, `OGG` |

<a id="safety"></a>
### `// правила безопасности`

1. Не записывайте новые данные на диск, флешку или телефон, с которого пропали файлы — это может перезаписать удалённые сектора.
2. Всегда выбирайте папку сохранения на **другом** накопителе.
3. Не форматируйте носитель до завершения восстановления.

> Программа не содержит сетевых модулей, не обращается к интернету и открывает физические диски строго в режиме чтения (`read-only`).

<a id="dev"></a>
### `// разработка`

```bash
# Windows (с поддержкой прямого WPD)
pip install "comtypes>=1.4.10"
python -m lazarus

# Linux / macOS (телефоны MTP — без sudo)
python3 -m lazarus

# Linux / macOS (физические диски и флешки /dev/*)
sudo python3 -m lazarus

# Тесты
python3 -m unittest discover -s tests -v
```

Структура репозитория:
- `lazarus/` — модульное ядро (устройства, Linux MTP, Windows WPD, NTFS `$MFT`, карверы, чекпоинты, Tkinter UI)
- `desktop/vernifile_v5.py` — совместимая точка входа для сборки PyInstaller
- `tests/` — модульные тесты ядра
- `.github/assets/` — логотип (`lazarus-logo.svg`) и адаптивные баннеры (`banner-dark.svg`, `banner-light.svg`)

---

Лицензия: [MIT](LICENSE)

<p align="right"><sub><code>0ch00mexe // EOF</code></sub></p>
