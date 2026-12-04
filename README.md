# IPSUMInstaller

## Описание

Двусторонняя блокировка IPv4-трафика (входящего, исходящего и транзитного) по спискам IPSUM через ipset и UFW/iptables. Поддерживает выбор уровня списка. Список обновляется ежедневно в 03:15, правила защиты проверяются каждые 2 минуты. IPv6 не фильтруется.

Поддерживаемые системы: Debian/Ubuntu; root, systemd, cron.

## Установка

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/IPSUMInstaller/main/IPSUMInstaller.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s")'
```

Дополнительные параметры запуска:

- `install` / `--install` — установить/обновить без главного меню.

## Настройка

- **Файрвол:** UFW или iptables (RAW).
- **Уровень IPSUM:** от 1 до 8 (по умолчанию 3); более высокий уровень требует совпадения в большем числе исходных списков.
- **Обновление при загрузке:** включить или отключить при первой установке.
- **Пользовательский URL:** при изменении уровня выбрать, сохранить ли ранее заданный URL списка (если имеется).

## Удаление

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/IPSUMInstaller/main/IPSUMInstaller.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s") --uninstall'
```

## Файлы и службы

| Путь | Назначение |
|---|---|
| `/etc/ipsum/` | Конфигурация |
| `/var/lib/ipsum/` | Состояние и список адресов |
| `/usr/local/bin/update-blocklist.sh` | Обновление списка и управление правилами |
| `/var/log/blocklist_update.log` | Журнал обновлений |
| `/etc/logrotate.d/ipsum-protection` | Ротация журнала |

| Служба | Назначение |
|---|---|
| `ipsum-ipset.service` | Восстановление ipset при загрузке |
| `ipsum-rules.service` | Проверка и восстановление правил |
| `ipsum-rules.timer` | Проверка каждые 2 минуты |
| `ipsum-update.service` | Обновление при загрузке (опционально) |
| `cron` | Ежедневное обновление списка |

## Диагностика

```bash
# Состояние таймера
systemctl status ipsum-rules.timer

# Список ipset
sudo ipset list -n

# Расписание обновлений
sudo crontab -l

# Журнал обновлений
sudo tail -n 50 /var/log/blocklist_update.log
```

Ручное обслуживание:

```bash
# Обновление списка
sudo /usr/local/bin/update-blocklist.sh update

# Проверка и восстановление правил
sudo /usr/local/bin/update-blocklist.sh ensure-rules

# Восстановление ipset
sudo /usr/local/bin/update-blocklist.sh restore
```
