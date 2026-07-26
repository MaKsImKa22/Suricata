# Звіт з Suricata IDS

**Тема:** Розгортання та конфігурація системи виявлення вторгнень (IDS) Suricata, створення кастомних правил та перевірка їх спрацьовування.  
**Платформа / ОС:** Kali Linux  

---

## 1. Мета роботи
- Встановити, налаштувати та запустити систему виявлення вторгнень (IDS) Suricata.
- Ознайомитися з текстовими логами розбору мережевого трафіку (`fast.log` та `eve.json`).
- Навчитися створювати та інтегрувати власні правила (custom rules) для моніторингу ICMP та HTTP трафіку.
- Перевірити коректність спрацьовування правил за допомогою утиліт `ping` та `curl`.

---

## 2. Покрокове виконання роботи

### Крок 1. Запуск Suricata та первинна перевірка логування (`fast.log`)
Після встановлення та запуску служби Suricata було перевірено вміст текстового лог-файлу `/var/log/suricata/fast.log` за допомогою команди:
```bash
sudo tail -f /var/log/suricata/fast.log
```
У логах зафіксовано базові сповіщення від стандартного набору правил (зокрема `GPL ATTACK_RESPONSE id check returned root` та `ET INFO Possible Kali Linux hostname in DHCP Request Packet`).

![Крок 1 — Перегляд fast.log](1.png)
*Рисунок 1: Моніторинг логу /var/log/suricata/fast.log у реальному часі.*

---

### Крок 2. Генерирація тестового трафіку для стандартних правил IDS
Для перевірки реакції Suricata на відомі шаблони атак за допомогою інструменту `curl` виконано серію HTTP-запитів до тестового ресурсу `testmynids.org`:
```bash
curl http://testmynids.org/uid/index.html
```
Сервер повернув рядок `uid=0(root) gid=0(root) groups=0(root)`, що є типовим сигнатурним тригером для IDS.

![Крок 2 — Тестовий запит curl](2.png)
*Рисунок 2: Виконання запитів curl до тестового домену testmynids.org.*

---

### Крок 3. Аналіз статистики Suricata у форматі JSON (`eve.json`)
Виконано перегляд системної статистики функціонування Suricata через лог `eve.json` з фільтрацією подій за типом `stats` за допомогою утиліти `jq`:
```bash
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="stats")'
```
Отримано детальну інформацію про захоплені пакети (`kernel_packets: 769`), відсутність втрат (`kernel_drops: 0`) та стан AF_PACKET.

![Крок 3 — Перегляд статистики eve.json](3.png)
*Рисунок 3: Структурована статистика роботи Suricata в форматі JSON.*

---

### Крок 4. Детальний аналіз сповіщень безпеки в `eve.json`
Перевірено формування сповіщень про загрози (алертів) у логу `eve.json`:
```bash
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'
```
На скріншоті видно повну метаінформацію про зафіксовану подію: IP-адреси відправника та отримувача, використовувані порти, протокол TCP, назву сигнатури (`GPL ATTACK_RESPONSE id check returned root`), рівень пріоритету та категорію.

![Крок 4 — Подiя alert в eve.json](4.png)
*Рисунок 4: Деталізований запис сповіщення про загрозу в eve.json.*

---

### Крок 5. Створення базового кастомного правила ICMP
Для додавання користувацьких правил створено/віддаговано файл `/var/lib/suricata/rules/local.rules` за допомогою текстового редактора `nano`:
```bash
sudo nano /var/lib/suricata/rules/local.rules
```
Додано перше правило для виявлення ICMP-запитів (Ping):
```suricata
alert icmp any any -> any any (msg:"ICMP Ping detected"; sid:10002; rev:1;)
```

![Крок 5 — Створення local.rules](5.png)
*Рисунок 5: Редагування файлу /var/lib/suricata/rules/local.rules.*

---

### Крок 6. Конфігурація Suricata для завантаження `local.rules`
Внесення змін до головного конфігураційного файлу `/etc/suricata/suricata.yaml` для підключення файлу з власними правилами. У секції `rule-files` додано файл `local.rules`:
```yaml
default-rule-path: /var/lib/suricata/rules

rule-files:
  - suricata.rules
  - local.rules
```

![Крок 6 — Налаштування suricata.yaml](6.png)
*Рисунок 6: Підключення local.rules у конфігурації /etc/suricata/suricata.yaml.*

---

### Крок 7. Тестування базового правила ICMP
Після перезапуску Suricata виконано відправку ICMP-пакетів за допомогою команди:
```bash
ping -c 3 8.8.8.8
```
У паралельному терміналі в логу `fast.log` зафіксовано успішне спрацьовування правила з текстовим повідомленням `"ICMP Ping detected"` (SID: 10002).

![Крок 7 — Спрацьовування правила ICMP](7.png)
*Рисунок 7: Перевірка спрацьовування правила ICMP Ping detected у fast.log.*

---

### Крок 8. Додавання додаткових кастомних правил
Відповідно до завдання, зупинено Suricata та додано два нові кастомні правила з модифікованим текстом сповіщень у `/var/lib/suricata/rules/local.rules`:
```suricata
# main rule
alert icmp any any -> any any (msg:"ICMP Ping detected"; sid:10002; rev:1;)

# custom 1 (на ICMP / Ping)
alert icmp any any -> any any (msg:"Custom Rule 1: Ping ICMP Detected"; sid:100001; rev:1;)

# custom 2 (на HTTP-запит)
alert http any any -> any any (msg:"Custom Rule 2: HTTP Traffic Detected"; sid:100002; rev:1;)
```

![Крок 8 — Додавання двох додаткових правил](8.png)
*Рисунок 8: Файл local.rules з двома новими кастомними правилами.*

---

### Крок 9. Підтвердження функціональності всіх кастомних правил
Здійснено запуск Suricata та комплексну перевірку функціонування створених правил:
1. Виконано команду `ping -c 2 8.8.8.8` — у логу `fast.log` з'явилися відповідні сповіщення `"Custom Rule 1: Ping ICMP Detected"` (SID: 100001).
2. Виконано HTTP-запит за допомогою `curl http://neverssl.com` — у логу миттєво зафіксовано серію алертів `"Custom Rule 2: HTTP Traffic Detected"` (SID: 100002).

![Крок 9 — Перевірка роботи Custom Rule 1 та Custom Rule 2](9.png)
*Рисунок 9: Фіксація алертів у fast.log при виконанні ping та HTTP-запиту через curl.*

---

## 3. Висновки
У ході виконання було успішно розгорнуто та налаштовано систему виявлення вторгнень Suricata IDS у середовищі Kali Linux. Проаналізовано формати логування `fast.log` та `eve.json`. Успішно створено та протестовано кастомні правила для моніторингу мережевих протоколів ICMP та HTTP, що підтверджено відповідними логами спрацьовування.
