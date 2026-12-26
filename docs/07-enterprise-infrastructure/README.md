# Инфраструктура предприятия: что поддерживается сейчас

Этот раздел — **целевая архитектура** 📋💡 для развития ServerGuard и лаборатории. Перед ней — то, что есть в коде.

## Каталог типов серверов в Desktop ✅ (только классификация)

`super_admin/assets/InfrastructureManager.cpp`, `kAssetRows`: 118 типов в 10 категориях. Тип, категория и профиль агента сохраняются в `servers.metadata` (`asset_category`, `asset_type`, `agent_profile`) и в колонке `servers.server_type` (одно из `general, database, application, web, iot, industrial, virtual, physical, other`).

| Категория | Типов | Примеры | Профиль по умолчанию |
|---|---|---|---|
| IT / Business systems | 16 | web, application, file, proxy, bastion | IT Standard (bastion — Restricted) |
| Enterprise systems | 11 | ERP, CRM, MES, WMS, HR, BI, EDI | IT Standard |
| Databases | 9 | SQL, NoSQL, replica, data warehouse, time-series | IT Standard |
| Network infrastructure | 12 | DNS, DHCP, NTP, VPN, firewall, router, mail | IT Standard / Restricted / Discovery |
| Security and monitoring | 13 | monitoring, logging, SIEM, IDS, IPS, EDR, NDR, SOC | IT Standard / Restricted |
| Backup and recovery | 6 | backup, archive, DR, replication | Restricted |
| Virtualization and cloud | 9 | hypervisor, container host, Kubernetes | IT Standard / Restricted |
| IoT / Edge | 12 | MQTT broker, edge gateway, telemetry | разные |
| ICS / OT | 16 | SCADA, HMI, historian, OPC UA, engineering, protocol gateway | **OT Passive** |
| Industrial equipment | 14 | PLC, RTU, DCS, IED, industrial switch/firewall/router | OT Passive / Discovery |

**Важно.** Профиль агента (`IT_STANDARD`, `OT_PASSIVE`, `RESTRICTED`, `DISCOVERY`) сейчас **только записывается** в metadata и показывается в Desktop. Ни Central, ни агент не меняют по нему набор модулей или поведение (поиск `agent_profile` в `installer/` не находит использований). Агент — один и тот же Linux-агент с одинаковыми модулями.

## Фактическая степень реализации направлений

| Направление | Статус | Что есть | Чего нет |
|---|---|---|---|
| Linux-серверы | ✅ | Агент 1.8.0 (Ubuntu 22.04+/Debian, systemd, journald), SSH-установка | Другие init-системы, RHEL-проверки не проводились |
| Windows-серверы | 📋 | Тип в каталоге | Агента нет; Desktop работает на Windows, но это клиент |
| Серверы БД | 🟡 | Классификация; модуль портов распознаёт postgres, mysql, mongod, redis… | Мониторинг БД (репликация, запросы, роли) |
| Серверы приложений, веб | 🟡 | Классификация, порты, процессы | Проверки служб, HTTP |
| Файловые серверы | 🟡 | Классификация, распознавание smbd/nfs | Аудит доступа к файлам |
| Резервное копирование | 🟡 | Классификация | Контроль заданий; у самого Central нет плановых копий |
| Виртуализация | 🟡 | Классификация | Интеграция с гипервизорами |
| ИБ-инфраструктура | 🟡 | События агента, уведомления, журнал | Экспорт в SIEM (syslog/CEF), IDS-интеграция |
| АСУП (ERP, MES) | 🟡 | Классификация серверов приложений | Специфичные проверки |
| SCADA, HMI, OPC UA, historian | 📋 | Классификация, профиль OT Passive (метка) | Пассивного режима в агенте нет; протоколы OT не понимаются |
| PLC, RTU, IED | 📋 | Классификация | Агент на них не ставится; опроса или пассивного сбора нет |
| Сетевое оборудование | 📋 | Классификация, профиль Discovery (метка) | SNMP, NETCONF, syslog-приём |
| Сети, VPN WireGuard | 📋 | Таблицы `vpn_*`, модули установщика `wireguard` | Не вызываются; раздел Networks — заглушка |

## Документы

- [corporate-it.md](corporate-it.md) — корпоративная IT
- [asup.md](asup.md) — АСУП
- [asutp.md](asutp.md) — АСУТП
- [industrial-network.md](industrial-network.md) — промышленная сеть
- [security-infrastructure.md](security-infrastructure.md) — ИБ
