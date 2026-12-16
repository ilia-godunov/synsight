# Архитектурный анализ: кроссплатформенная C++ библиотека мониторинга сетевых соединений `SynSight` (`libsynsight`)

**Версия документа:** 2.0 (после независимого архитектурного ревью)  
**Статус:** Архитектурный проект / основа для PoC и ТЗ  
**Целевой артефакт:** Статическая C++20 библиотека (`libsynsight.a` на Linux, `synsight.lib` на Windows)  
**Поддерживаемые ОС:** Windows 10 (21H2+), Windows 11; Linux (Ubuntu 24.04+, ядро 6.8+)

---

## 1. Резюме и границы применимости (Scope)

### 1.1. Вывод о реализуемости
Задача **полностью реализуема** в виде кроссплатформенной статической C++ библиотеки без разработки собственного драйвера ядра (`.sys` / kernel module). Реализация опирается на штатные механизмы интроспекции и трассировки ОС, однако накладывает строгие требования на привилегии хост-процесса и требует аккуратного согласования моделей данных между платформами.

### 1.2. Границы первой версии (Scope v1.0)
* **Входит в v1.0:**
  * Снимок текущих исходящих сетевых соединений/потоков (`Snapshot`) и подписка на события в реальном времени (`Notifications`).
  * Протоколы: **TCP** (обязательно) и **UDP / QUIC** (опционально отключаемый модуль с TTL-дедупликацией потоков).
  * Семейства адресов: **IPv4** и **IPv6** (включая IPv4-mapped IPv6).
  * Идентификация процесса-инициатора (`PID`, устойчивый идентификатор экземпляра процесса, путь к исполняемому файлу).
  * Атрибуция контейнеров и network namespaces на Linux (`netns_inode` / `netns_cookie`, `cgroup_id`).
* **Не входит в v1.0 (Non-Goals):**
  * Блокировка или модификация трафика (firewall / WFP callout / Netfilter / XDP drop).
  * Глубокий разбор полезной нагрузки пакетов (DPI / TLS SNI / HTTP заголовки).
  * Самостоятельное повышение привилегий библиотекой (privilege escalation).

---

## 2. Модель данных и семантика событий

### 2.1. Определение «сетевого соединения» и «потока»

Поскольку TCP и UDP имеют принципиально разную семантику на уровне транспортного протокола, библиотека разделяет модели отслеживания:

1. **TCP Connection:**
   * В `Snapshot` попадают сокеты в активных состояниях установления и обмена данными: `SYN_SENT`, `ESTABLISHED`, `FIN_WAIT1`, `FIN_WAIT2`, `CLOSE_WAIT`, `CLOSING`, `LAST_ACK`. Состояния `LISTEN` и `TIME_WAIT` исключаются по умолчанию (могут быть включены флагом конфигурации).
   * В `Notifications` отслеживаются:
     * `TcpConnectAttempt` — переход в `SYN_SENT` (попытка исходящего соединения);
     * `TcpConnected` — переход в `ESTABLISHED` (успешно установленное соединение);
     * `TcpClosed` — переход в `CLOSED` / разрыв соединения.
2. **UDP Flow (квази-соединение):**
   * У UDP отсутствует состояние `ESTABLISHED`, а приложения массово используют `sendto()` / `sendmsg()` без предварительного `connect()` (DNS, QUIC / HTTP/3, WebRTC, VoIP).
   * Библиотека моделирует исходящую активность UDP как **UDP Flow** — агрегированный поток по кортежу:
     `(ProcessInstanceId, address_family, local_ip, local_port, remote_ip, remote_port)`
   * **Жизненный цикл UDP Flow:**
     * При первой исходящей датаграмме (или вызове `connect()` с удаленным адресом) генерируется событие `UdpFlowStarted`.
     * Повторные пакеты в рамках того же кортежа обновляют метку `last_seen_ts` внутри библиотеки и **не дублируются** в пользовательский callback до истечения `udp_idle_timeout` (по умолчанию `60` секунд).
     * По истечении `udp_idle_timeout` без активности генерируется `UdpFlowExpired`.
   * В `Snapshot` попадают только «подключенные» UDP-сокеты (у которых в таблице ОС заполнен `remote_addr != 0.0.0.0 / ::`), а также активные потоки из внутреннего трекера, если мониторинг уже запущен.

### 2.2. Устойчивая идентификация экземпляра процесса (`ProcessInstanceId`)

Использование голого `PID` в асинхронной системе небезопасно из-за повторного использования PID операционной системой (`PID reuse`). Библиотека использует составной идентификатор:

```cpp
namespace synsight {

struct ProcessInstanceId {
    uint32_t pid = 0;
    uint64_t start_time_ns = 0; // Windows: FILETIME создания процесса (100ns -> ns)
                                // Linux: start_time из /proc/[pid]/stat или task_struct->start_boottime

    auto operator<=>(const ProcessInstanceId&) const = default;
};

} // namespace synsight
```

### 2.3. Публичные сущности данных

```cpp
namespace synsight {

enum class Protocol : uint8_t { Tcp, Udp };
enum class AddressFamily : uint8_t { IPv4, IPv6 };

enum class EventType : uint8_t {
    SnapshotEntry,
    TcpConnectAttempt,
    TcpConnected,
    TcpClosed,
    UdpFlowStarted,
    UdpFlowExpired
};

enum class DataCompleteness : uint8_t {
    Complete = 0,
    ProcessExitedEarly = 1 << 0, // Процесс завершился до разрешения exe_path
    AccessDenied       = 1 << 1, // Недостаточно прав для чтения пути/метаданных
    PartialMetadata    = 1 << 2  // Часть полей недоступна на текущей версии ОС
};

struct Endpoint {
    AddressFamily family = AddressFamily::IPv4;
    std::array<uint8_t, 16> bytes{}; // IPv4 хранится в первых 4 байтах (network byte order)
    uint16_t port = 0;               // host byte order
};

struct ProcessInfo {
    ProcessInstanceId instance_id;
    std::optional<std::string> exe_path; // UTF-8 путь к бинарнику (если разрешен)
    std::optional<std::string> comm;     // Короткое имя процесса (Linux task->comm / Windows image name)
    uint64_t cgroup_id = 0;              // Linux: cgroup v2 ID (0 на Windows)
    uint64_t netns_id = 0;               // Linux: inode или netns cookie (0 на Windows)
    bool is_container = false;           // true, если netns != host netns
};

struct ConnectionInfo {
    uint64_t connection_id = 0; // Внутренний монотонный ID записи в трекере
    Protocol protocol = Protocol::Tcp;
    Endpoint local;
    Endpoint remote;
    uint32_t tcp_state = 0;     // Нативное состояние TCP (для Protocol::Tcp)
};

struct NetworkEvent {
    uint64_t sequence_id = 0;   // Монотонный порядковый номер события (для обнаружения пропусков)
    uint64_t timestamp_ns = 0;  // Монотонная метка времени ОС (CLOCK_BOOTTIME / QPC)
    EventType type = EventType::SnapshotEntry;
    ProcessInfo process;
    ConnectionInfo connection;
    uint8_t completeness_flags = 0; // Битовая маска DataCompleteness
};

} // namespace synsight
```

---

## 3. Платформенная архитектура и механизмы ОС

### 3.1. Сводная таблица механизмов

| Подсистема | Windows 10 (21H2+) / Windows 11 | Linux (Ubuntu 24.04+, ядро 6.8+) |
| :--- | :--- | :--- |
| **1. Snapshot (Снимок)** | **IP Helper API**: `GetExtendedTcpTable` и `GetExtendedUdpTable` с классом `TCP_TABLE_OWNER_PID_ALL` / `UDP_TABLE_OWNER_PID` (IPv4 и IPv6). | **Netlink `SOCK_DIAG`** (`NETLINK_INET_DIAG` для TCP и UDP, IPv4/IPv6) + сканирование `/proc/[pid]/fd/` для маппинга `socket:[inode] → ProcessInstanceId`. |
| **2. Notifications (События)** | **ETW (Event Tracing for Windows)**: именованная real-time сессия `SynSightEtwSession` на базе `Microsoft-Windows-Kernel-Network` (GUID `{7dd42a49-5329-4832-8dfd-43d979153a88}`) + `Microsoft-Windows-Kernel-Process` для кэша процессов. | **eBPF (CO-RE через `libbpf`)**, вшитый через BPF Skeleton (`synsight_bpf`): tracepoint `sock:inet_sock_set_state` (TCP), `fentry`/`kprobe` на `udp_sendmsg` и `udpv6_sendmsg` (UDP), tracepoints `sched:sched_process_exec` и `sched:sched_process_exit` (кэш процессов), передача через **BPF Ring Buffer**. |

### 3.2. Детализация ETW (Windows)

Для исключения конфликтов с глобальным `NT Kernel Logger` (в системе может существовать только одна сессия `NT Kernel Logger`), `libsynsight` создает собственную именованную сессию `SynSightEtwSession` (`EVENT_TRACE_REAL_TIME_MODE`).

| Провайдер | События (OpCode / EventId) | Извлекаемые поля | Семантика и ограничения |
| :--- | :--- | :--- | :--- |
| `Microsoft-Windows-Kernel-Network` | TCP Connect (`12` / `15`), Disconnect (`13` / `16`), Reconnect (`14`) (IPv4 & IPv6) | `PID`, `saddr`, `daddr`, `sport`, `dport`, `size` | Фиксируют исходящее установление и закрытие TCP. На некоторых сборках Windows `PID` в завершающих событиях может быть `0` или `4` (System) — требуется корреляция через `ConnectionTracker` по кортежу адресов/портов. |
| `Microsoft-Windows-Kernel-Network` | UDP Send (`10` IPv4 / `26` IPv6) | `PID`, `saddr`, `daddr`, `sport`, `dport` | Фиксируют отправку исходящей UDP-датаграммы. Высокая частота на QUIC/DNS; требуется агрегация в UDP Flow в user-space. |
| `Microsoft-Windows-Kernel-Process` | ProcessStart (`1`), ProcessStop (`2`) | `ProcessID`, `CreateTime`, `ImageName` | Поддерживает актуальный кэш `PID → ProcessInstanceId + exe_path` без дорогостоящих вызовов `OpenProcess` на каждый пакет. |

*Примечание по гигиене ETW:* Именованная ETW-сессия переживает аварийное завершение процесса-хоста. При старте библиотека проверяет существование сессии `SynSightEtwSession` и при наличии флага `reclaim_existing_etw_session = true` останавливает старую сессию перед созданием новой.

### 3.3. Детализация eBPF (Linux)

| Точка подключения (Hook) | Тип hook | Извлекаемый контекст в ядре | Ограничения и требования |
| :--- | :--- | :--- | :--- |
| `sock:inet_sock_set_state` | Stable Tracepoint | `pid`, `tgid`, `start_boottime`, `family`, `saddr`, `daddr`, `sport`, `dport`, `oldstate`, `newstate`, `netns_cookie`, `cgroup_id` | Стабильный ABI ядра. Фильтруем переходы в `TCP_SYN_SENT`, `TCP_ESTABLISHED` и `TCP_CLOSE` (только для `protocol == IPPROTO_TCP`). |
| `udp_sendmsg` / `udpv6_sendmsg` | `fentry` (с fallback на `kprobe`) | `tgid`, `start_boottime`, `sk` (`saddr`, `sport`), `msg->msg_name` или `sk->daddr/dport`, `netns_cookie`, `cgroup_id` | Не является стабильным ABI ядра; требуется BTF (`/sys/kernel/btf/vmlinux`). Не перехватывает receive-only UDP. |
| `sched:sched_process_exec` / `exit` | Stable Tracepoint | `tgid`, `start_boottime`, `filename` (до `MAX_PATH`) | Гарантирует сохранение `exe_path` для короткоживущих процессов (`curl`, скрипты), которые завершаются до обработки события в user-space. |

---

## 4. Внутренняя архитектура библиотеки (`libsynsight`)

### 4.1. Логические компоненты

```
+-----------------------------------------------------------------------+
|                        Public C++20 API (synsight::)                  |
|            Monitor / Config / Snapshot / Callbacks / Stats            |
+-----------------------------------+-----------------------------------+
                                    |
+-----------------------------------v-----------------------------------+
|                         Core Engine (OS-agnostic)                     |
|  +--------------------+  +--------------------+  +-----------------+  |
|  | SyncOrchestrator   |  | ConnectionTracker  |  | AddressClassifier| |
|  | (Snapshot + Stream)|  | (TCP + UDP Flow)   |  | (External IP)   |  |
|  +--------------------+  +--------------------+  +-----------------+  |
|  +--------------------+  +-----------------------------------------+  |
|  | ProcessResolver    |  | BoundedEventQueue + CallbackDispatcher  |  |
|  | (PID+start_time)   |  | (Backpressure & Drop Counters)          |  |
|  +--------------------+  +-----------------------------------------+  |
+-----------------------------------+-----------------------------------+
                                    |
          +-------------------------+-------------------------+
          v                                                   v
+-------------------+                               +-------------------+
|  Windows Backend  |                               |   Linux Backend   |
| - IP Helper API   |                               | - Netlink DIAG    |
| - ETW Consumer    |                               | - /proc scanner   |
| - Win32 Proc Info |                               | - libbpf RingBuf  |
+-------------------+                               +-------------------+
```

1. **`PlatformBackend`** — абстракция над ОС для снятия снимка и запуска/остановки потока событий ядра.
2. **`ProcessResolver`** — потокобезопасный кэш `ProcessInstanceId → ProcessInfo`. Обогащается событиями старта/завершения процессов из ядра и ленивыми запросами к ОС (`QueryFullProcessImageNameW` / `/proc/[pid]/exe`) при промахе кэша.
3. **`AddressClassifier`** — модуль фильтрации и классификации IPv4/IPv6 адресов (определение «внешнего» сетевого сервиса).
4. **`ConnectionTracker`** — таблица активных TCP-соединений и UDP-потоков, управление `udp_idle_timeout`, генерация `UdpFlowExpired` и привязка закрытий TCP к процессу-инициатору.
5. **`SyncOrchestrator`** — координатор начальной синхронизации `Snapshot` и `Notifications`.
6. **`BoundedEventQueue` & `CallbackDispatcher`** — кольцевой буфер фиксированной емкости с политикой сброса при переполнении и выделенный поток доставки событий пользователю.

### 4.2. Потоковая модель и жизненный цикл

* **`take_snapshot()`** — синхронный блокирующий вызов (выполняется в потоке вызывающего кода, не требует запущенного мониторинга).
* **`start()` / `stop()`** — управляют двумя внутренними фоновыми потоками библиотеки:
  1. **`CollectorThread` (высокий приоритет):** вычитывает события из ETW (`ProcessTrace`) или BPF Ring Buffer (`ring_buffer__poll`), выполняет первичную фильтрацию IP и кладет легкую структуру события в `BoundedEventQueue`. Никогда не вызывает пользовательский код напрямую.
  2. **`DispatcherThread`:** забирает события из `BoundedEventQueue`, при необходимости дообогащает `ProcessInfo`, обновляет `ConnectionTracker` и вызывает пользовательский `OnEventCallback`.
* **Обработка исключений и переполнения:**
  * Любое исключение из пользовательского `OnEventCallback` перехватывается внутри `DispatcherThread` (исключение не должно уронить фоновый поток), инкрементирует счетчик `callback_exceptions` и передается в `OnErrorCallback`.
  * При заполнении `BoundedEventQueue` (медленный потребитель) новые события отбрасываются без блокировки `CollectorThread`, инкрементируется `dropped_internal_queue`, а при возобновлении места вызывается `OnDropCallback`.
* **Безопасное завершение:** деструктор `synsight::Monitor` гарантированно вызывает `stop()` и дожидается `join()` обоих потоков. Вызов `stop()` изнутри пользовательского callback запрещен (возвращает `ErrorCode::InvalidContext` во избежание deadlock).

### 4.3. Протокол начальной синхронизации (`Snapshot` + `Notifications`)

Для исключения пропусков и дублей при запуске мониторинга (`start_with_sync()`) применяется трехфазный алгоритм:

1. **Фаза 1 (Включение потока):** Запускается `CollectorThread` и подписка на события ядра (ETW / eBPF). Все приходящие события буферизуются в `SyncBuffer` с фиксацией монотонного `timestamp_ns`.
2. **Фаза 2 (Снятие снимка):** Фиксируется `T_snap_start`, выполняется `take_snapshot()`, фиксируется `T_snap_end`.
3. **Фаза 3 (Согласование и дедупликация):**
   * Записи из `Snapshot` загружаются в `ConnectionTracker` и отдаются потребителю с типом `EventType::SnapshotEntry`.
   * События из `SyncBuffer` проигрываются поверх состояния `ConnectionTracker`:
     * События `TcpConnected` / `UdpFlowStarted` с `timestamp_ns <= T_snap_end`, чьи кортежи `(ProcessInstanceId, proto, local, remote)` уже присутствуют в `Snapshot`, помечаются как дубликаты начального состояния и подавляются.
     * События `TcpClosed`, произошедшие в интервале `[T_snap_start, T_snap_end]`, удаляют запись из `ConnectionTracker` и доставляются потребителю, гарантируя консистентность конечного автомата.

---

## 5. Классификация «внешних сетевых сервисов» (`AddressClassifier`)

Поскольку понятие «внешний сервис» зависит от продуктового сценария (публичный интернет vs корпоративная интрасеть vs VPN), фильтрация вынесена в настраиваемый модуль `AddressClassifier`:

1. **Нормализация адресов:** IPv4-mapped IPv6 адреса (`::ffff:a.b.c.d`) перед проверкой распаковываются в чистый IPv4, чтобы исключить обход правил фильтрации через dual-stack сокеты.
2. **Базовые исключения (по умолчанию отбрасываются как локальные):**
   * Loopback: `127.0.0.0/8`, `::1/128`
   * Unspecified: `0.0.0.0/8`, `::/128`
   * Link-Local: `169.254.0.0/16`, `fe80::/10`
   * Broadcast & Multicast: `255.255.255.255/32`, `224.0.0.0/4`, `ff00::/8`
   * Частные сети (RFC 1918 & RFC 4193): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`
   * Carrier-Grade NAT (RFC 6598): `100.64.0.0/10` (настраивается отдельно, так как ряд VPN-провайдеров и провайдеров связи используют этот диапазон).
3. **Режимы работы с Proxy и VPN:**
   * **Локальный прокси (например, SOCKS5/HTTP на `127.0.0.1:1080`):** при включении `ignore_loopback = true` библиотека фиксирует внешнее соединение от самого процесса-прокси, но не связывает его с браузером (без инспекции протокола прокси это фундаментальное ограничение уровня L3/L4).
   * **VPN (TUN/TAP):** сокеты приложений привязаны к внешним IP назначения и корректно определяются как внешние; трафик самого VPN-клиента до VPN-шлюза также виден как внешнее UDP/TCP-соединение.
4. **Пользовательские списки:** поддержка `allow_cidrs` и `deny_cidrs` в `MonitorConfig` для переопределения правил (например, включение корпоративных подсетей в список «внешних» целевых сервисов).

---

## 6. Модель привилегий, обработка ошибок и приватность

### 6.1. Модель привилегий

Статическая библиотека выполняется в адресном пространстве приложения-хоста и **не может самостоятельно повысить свои права**. Поддерживаются два архитектурных паттерна развертывания:
* **Паттерн А (Elevated Host):** Приложение-хост (например, EDR-агент, системный демон или служба мониторинга) запускается с необходимыми привилегиями.
* **Паттерн Б (Privileged Broker + IPC):** Приложение пользователя работает с обычными правами, а `libsynsight` встраивается в отдельный фоновый системный сервис, отдающий события клиенту по локальному IPC (Named Pipes / Unix Domain Socket).

**Требуемые права по платформам:**

| Операция | Windows 10 / 11 | Linux (Ubuntu 24.04+) |
| :--- | :--- | :--- |
| **Snapshot (таблица сокетов)** | Обычный пользователь (Standard User) | Обычный пользователь (через `SOCK_DIAG`), но маппинг чужих `inode → PID` требует `root` или `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE`. |
| **Snapshot (пути к exe чужих процессов)** | Право доступа (access right) `PROCESS_QUERY_LIMITED_INFORMATION` + включенная привилегия `SeDebugPrivilege` для системных/защищенных процессов (кроме PPL). | `root` или `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` для чтения `/proc/[pid]/exe`. |
| **Notifications (ETW / eBPF)** | Права **Administrator** / `LocalSystem` либо членство учетной записи в группе **Performance Log Users**. | `root` либо набор capabilities: `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` (для ряда сетевых структур) + `CAP_DAC_READ_SEARCH`. |

### 6.2. Обработка ошибок и частичная деградация (Graceful Degradation)

Библиотека разделяет инициализацию `Snapshot` и `Notifications`. Если хост-процесс запущен без прав администратора/`CAP_BPF`, вызов `take_snapshot()` остается работоспособным (с пометкой `DataCompleteness::AccessDenied` для недоступных путей процессов), а `start()` возвращает диагностический код ошибки:

* `ErrorCode::Ok`
* `ErrorCode::InsufficientPrivileges` — не хватает прав/capabilities для ETW или загрузки eBPF.
* `ErrorCode::BtfNotAvailable` — на Linux отсутствует `/sys/kernel/btf/vmlinux` (для нестандартных ядер).
* `ErrorCode::EtwSessionConflict` — сессия `SynSightEtwSession` уже занята другим процессом (когда `reclaim_existing_etw_session == false`).
* `ErrorCode::PartialCapability` — TCP-мониторинг запущен, но перехват UDP недоступен (например, из-за блокировки `fentry`/`kprobe` политиками LSM / lockdown).

### 6.3. Безопасность и приватность

Данные о сетевой активности всех процессов в системе являются чувствительными метаданными:
* Библиотека не собирает аргументы командной строки (`cmdline`) и переменные окружения процессов по умолчанию, ограничиваясь путем к исполняемому файлу (`exe_path`).
* Внутренний кэш процессов очищается немедленно при получении события завершения процесса (`ProcessStop` / `sched_process_exit`).

---

## 7. Публичный C++20 API (`<synsight/monitor.hpp>`)

Заголовочный файл `<synsight/monitor.hpp>` не включает платформенные заголовки (`<windows.h>`, `<bpf/libbpf.h>`) и использует идиому Pimpl для стабильности ABI.

```cpp
#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace synsight {

enum class ErrorCode {
    Ok = 0,
    InvalidArgument,
    InvalidContext,
    InsufficientPrivileges,
    BtfNotAvailable,
    EtwSessionConflict,
    PartialCapability,
    PlatformFailure
};

struct MonitorConfig {
    bool enable_tcp = true;
    bool enable_udp = true;
    bool include_ipv6 = true;
    bool external_only = true;
    bool include_containers = true;
    bool reclaim_existing_etw_session = true;

    std::chrono::seconds udp_idle_timeout{60};
    size_t internal_queue_capacity = 65536;
    size_t os_ring_buffer_kb = 4096; // 4 MB для ETW / BPF RingBuf

    std::vector<std::string> allow_cidrs; // Принудительно считать внешними
    std::vector<std::string> deny_cidrs;  // Принудительно исключать
};

struct Stats {
    uint64_t events_emitted = 0;
    uint64_t events_deduplicated = 0;
    uint64_t dropped_os_buffer = 0;     // Потери на уровне ядра (ETW / BPF RingBuf)
    uint64_t dropped_internal_queue = 0; // Потери при переполнении очереди библиотеки
    uint64_t proc_cache_hits = 0;
    uint64_t proc_cache_misses = 0;
    uint64_t callback_exceptions = 0;
};

using OnEventCallback = std::function<void(const NetworkEvent&)>;
using OnDropCallback  = std::function<void(uint64_t dropped_count, bool is_os_level)>;
using OnErrorCallback = std::function<void(ErrorCode code, const std::string& message)>;

class Monitor {
public:
    explicit Monitor(MonitorConfig config = {});
    ~Monitor();

    Monitor(const Monitor&) = delete;
    Monitor& operator=(const Monitor&) = delete;
    Monitor(Monitor&&) noexcept;
    Monitor& operator=(Monitor&&) noexcept;

    // Синхронный снимок текущего состояния (Задача 1)
    [[nodiscard]] ErrorCode take_snapshot(std::vector<NetworkEvent>& out_events) const;

    // Запуск асинхронного мониторинга (Задача 2)
    [[nodiscard]] ErrorCode start(OnEventCallback on_event,
                                  OnDropCallback on_drop = nullptr,
                                  OnErrorCallback on_error = nullptr);

    // Запуск с начальной синхронизацией Snapshot + Notifications
    [[nodiscard]] ErrorCode start_with_sync(OnEventCallback on_event,
                                            OnDropCallback on_drop = nullptr,
                                            OnErrorCallback on_error = nullptr);

    void stop();
    [[nodiscard]] bool is_running() const noexcept;
    [[nodiscard]] Stats get_stats() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace synsight
```

---

## 8. Специфические ограничения и лицензирование

### 8.1. Технические ограничения и компромиссы
1. **Стоимость Linux Snapshot (`inode → PID`):**
   * `NETLINK_INET_DIAG` возвращает сокеты и их `inode`, но не `PID`. Сопоставление требует обхода `/proc/[pid]/fd/` (`O(PIDs × FDs)`), что неатомарно и на нагруженных серверах (5 000+ процессов) может занимать `30–120 мс`.
   * *Митигация:* Snapshot документируется как *best-effort* срез; при активном мониторинге маппинг ускоряется за счет кэша процессов.
2. **Несоответствие видимости контейнеров на Linux:**
   * `SOCK_DIAG` видит сокеты только в том `netns`, в котором открыт netlink-сокет, тогда как eBPF перехватывает события глобально по всему ядру.
   * *Митигация:* При `include_containers = true` модуль Snapshot собирает уникальные `netns` из `/proc/[pid]/ns/net` и опрашивает `SOCK_DIAG` в каждом namespace, проставляя `netns_id` и `is_container = true` для согласованности с eBPF.
3. **Потеря событий под пиковой нагрузкой:**
   * Кольцевые буферы ETW и BPF Ring Buffer имеют фиксированный размер. При всплесках (DDoS, массовое сканирование, торренты) библиотека не блокирует ядро, а фиксирует факт потери через `Stats::dropped_os_buffer` и `OnDropCallback`.

### 8.2. Стратегия поставки статической библиотеки и лицензирование

| Платформа | Зависимости сборки и линковки | Лицензионная стратегия и SBOM |
| :--- | :--- | :--- |
| **Linux** | eBPF C-код компилируется в объектник на этапе сборки с помощью `clang -target bpf` и преобразуется в C-заголовок (`synsight_bpf.skel.h`) через `bpftool gen skeleton`. Внешние `.o` файлы в рантайме не требуются. | • **`libbpf`**: распространяется под двойной лицензией **LGPL-2.1 OR BSD-2-Clause**. Выбираем вариант **BSD-2-Clause** для безопасной статической линковки.<br>• **`libelf` и `zlib`**: `libelf` (из elfutils) имеет лицензию **LGPL-3.0**. Чтобы избежать требований LGPL-3.0 при статической линковке проприетарного ПО, `libelf` и `zlib` оставляются **динамическими системными зависимостями** (`-lelf -lz`) либо используется минимальный загрузчик BPF без `libelf`.<br>• **BPF-объекты ядра**: при использовании GPL-only BPF helpers (`bpf_get_current_task_btf` и др.) секция `LICENSE` внутри BPF-байткода указывается как `"GPL"` в соответствии с требованиями верификатора ядра Linux. |
| **Windows** | Статическая библиотека `synsight.lib` использует только штатные заголовки Windows SDK. | Потребитель линкуется со стандартными импорт-библиотеками ОС: `iphlpapi.lib`, `tdh.lib`, `advapi32.lib`, `ws2_32.lib` (без сторонних лицензионных обременений). |

---

## 9. Нефункциональные требования (NFR), матрица совместимости и план PoC

### 9.1. Целевые нефункциональные требования (NFR для верификации на PoC)

| Метрика | Целевой ориентир (Baseline) | Условия измерения |
| :--- | :--- | :--- |
| **Устойчивая пропускная способность** | до `10 000` событий/сек без потерь | Фильтрованный поток (TCP + дедуплицированный UDP) |
| **Пиковая нагрузка (Burst)** | `50 000` событий/сек в течение 2 сек | Допустимы потери `< 1%` с обязательной фиксацией в `dropped_os_buffer` |
| **Задержка доставки (Latency)** | `p95 < 15 мс`, `p99 < 50 мс` | От события в ядре до вызова `OnEventCallback` |
| **Потребление CPU (фоновое)** | `< 1.5%` одного ядра при `1 000` событий/сек | Суммарно `CollectorThread` + `DispatcherThread` |
| **Бюджет памяти (RSS)** | `< 32 МБ` (включая кэш процессов и ring-буферы) | При `os_ring_buffer_kb = 4096` и `10 000` активных соединений |
| **Время выполнения `take_snapshot()`** | `< 25 мс` на Windows; `< 80 мс` на Linux | Система с `1 000` процессов и `2 000` активных сокетов |

### 9.2. Матрица функциональной совместимости

| Функция | Windows 10 (21H2+) | Windows 11 | Linux (Ubuntu 24.04, kernel 6.8+) | Статус подтверждения |
| :--- | :---: | :---: | :---: | :--- |
| TCP IPv4 / IPv6 Snapshot | Да | Да | Да | Проектирование (требуется PoC) |
| UDP IPv4 / IPv6 Snapshot (`connect`ed) | Да | Да | Да | Проектирование (требуется PoC) |
| TCP Notifications (Connect / Close) | Да (ETW) | Да (ETW) | Да (eBPF tracepoint) | Проектирование (требуется PoC) |
| UDP Outbound Flow Notifications | Да (ETW) | Да (ETW) | Да (eBPF fentry/kprobe) | Требует проверки частоты/шума на PoC |
| Разрешение короткоживущих процессов | Да (ETW Process) | Да (ETW Process) | Да (eBPF `sched_process_exec`) | Проектирование (требуется PoC) |
| Атрибуция Docker / `netns` | Не применимо | Не применимо | Да (`netns_cookie` + `cgroup_id`) | Проектирование (требуется PoC) |
| Работа без прав Admin / `root` | Только Snapshot | Только Snapshot | Только Snapshot (свои процессы) | Подтверждено документацией ОС |

### 9.3. План проведения PoC и критерии приемки

1. **Этап 1 (Windows PoC):** Проверка `SynSightEtwSession` (`Microsoft-Windows-Kernel-Network` + `Kernel-Process`) и `GetExtendedTcpTable`/`GetExtendedUdpTable` на Windows 10 и Windows 11. Валидация корректности `PID` при закрытии TCP и шума на UDP/QUIC.
2. **Этап 2 (Linux PoC):** Сборка прототипа `synsight_bpf.skel.h` на Ubuntu 24.04 (ядро 6.8). Проверка `sock:inet_sock_set_state`, `fentry/udp_sendmsg`, `sched_process_exec`, измерение времени обхода `/proc/[pid]/fd/` и согласования `netns` с Docker-контейнерами.
3. **Этап 3 (Стресс- и краевые тесты):**
   * Запуск 1 000 короткоживущих процессов (`curl`) подряд — проверка доли разрешенных `exe_path` (`> 99%`) и отсутствия ошибок при `PID reuse`.
   * Генерация UDP-трафика через `sendto()` без `connect()` и HTTP/3 (QUIC) — проверка дедупликации по `udp_idle_timeout`.
   * Искусственное замедление `OnEventCallback` — проверка корректности работы `BoundedEventQueue` и счетчиков `dropped_internal_queue`.
   * Проверка работы в окружении с локальным SOCKS5-прокси и WireGuard/OpenVPN.
