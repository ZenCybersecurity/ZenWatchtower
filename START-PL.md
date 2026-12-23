# ZenWatchtower 0.3.0 na NVIDIA DGX Spark

**Wydanie do nadzorowanego pilotażu.** Kolektory Microsoft działają na DGX. W środowisku klienta wystarczą zatwierdzone aplikacje Entra ID, dostęp do odpowiednich usług i ich dzienników. Rozwiązanie nie wymaga dodatkowej maszyny w Azure, Azure Arc ani tunelu SSH do chmury. Nadal wymaga dostępu sieciowego do włączonych usług. Za usługi chmurowe, w tym zbieranie i odczyt logów, mogą obowiązywać opłaty.

## 1. Przepływ danych

1. Lokalny harmonogram Python wyznacza źródło, przedział czasowy i moment ponowienia odczytu. Stan każdego źródła zapisuje oddzielnie.
2. Przez lokalne gniazdo Unix przekazuje operację do usługi watchtower-ms działającej na koncie wtcollect. Usługa sprawdza identyfikator tenanta i zgodność zakresu z profilem zatwierdzonym przez administratora. Sama buduje zapytania z ustalonych szablonów.
3. PowerShell 7 pobiera tokeny OAuth 2.0 w trybie client credentials. Skrypty w katalogu collectors sprawdzają adres docelowy i wykonują wywołania HTTPS. Dostęp do Graph, Azure Resource Manager oraz Log Analytics wymaga tokenów dla odpowiednich usług. KQL wykonuje usługa Microsoft.
4. Do silnika detekcji wracają wybrane pola i agregaty. Zapis zdarzeń i przesunięcie kursora stanowią jedną transakcję. Przy błędzie system zachowuje ostatni zatwierdzony kursor. Spóźnione zdarzenia poza zakresem ponownego odczytu mogą wymagać ręcznego uzupełnienia.
5. Reguły, baza spraw, wstępne alerty i model działają na DGX. FortiGate zachowuje lokalny kolektor Python. Teams, Jira i zewnętrzne archiwum mają własne mechanizmy dostępu.

## 2. Wybór profilu

| Plik w katalogu azure | Co obejmuje | Kiedy go wybrać |
|---|---|---|
| graph-only.example.json | Jedna aplikacja, logowania interaktywne, audyt zarządzania rolami i przypisania ról katalogowych | Pierwszy test bez subskrypcji i Log Analytics |
| site.example.json | Azure, Log Analytics, inwentarz zasobów, Azure RBAC i role Entra | Podstawowy pilotaż |
| full.example.json | Dodatkowo alerty Defender, incydenty Sentinel oraz opcjonalny odczyt historii przez MCP | Środowisko z wymaganymi licencjami i uprawnieniami |

Skopiuj wybrany przykład do chronionego pliku poza katalogiem aplikacji. Zastąp przykładowe GUID-y. Pole tenant oznacza identyfikator katalogu. W apps podaj identyfikatory aplikacji (client ID). W workspaces podaj GUID-y obszarów roboczych Log Analytics (customer ID). Lista sentinel jest podzbiorem workspaces. W mcp_workspace podaj identyfikator zatwierdzonego obszaru Sentinel data lake lub pozostaw pusty ciąg. Do pliku JSON nie wpisuj sekretów ani kluczy.

Przy graph_events ustawionym na true Graph zastępuje dwa strumienie z tabel SigninLogs i AuditLogs. Zakres operacji katalogowych w Graph ogranicza się do kategorii RoleManagement. Pozostałe tabele, w tym logowania aplikacji i tożsamości zarządzanych, nadal wymagają Log Analytics. Przy false dane o logowaniach i operacjach PIM pochodzą z tabel. Nie kieruj tego samego strumienia do kilku monitorowanych obszarów.

## 3. Minimalizacja dostępu

Użyj oddzielnej rejestracji aplikacji dla każdej włączonej roli. Wszystkie dotyczą jednego tenanta. Usunięcie nieużywanego wpisu z apps wyłącza odpowiadającą mu integrację. Administrator Entra nadaje uprawnienia aplikacyjne Graph i udziela wymaganych zgód. Uprawnienia do Azure nadaje osobno w Azure RBAC.

| Profil | Zakres wymagany przez aktywne funkcje |
|---|---|
| identity | RoleManagement.Read.Directory do ról. AuditLog.Read.All przy graph_events. Uprawnienia katalogowe mogą obejmować cały tenant. |
| azure | Odczyt wskazanych subskrypcji, zasobów, obszarów i przypisań ról. Dostęp do zapytań i odczytu zatwierdzonych tabel Log Analytics. Dla incydentów Sentinel dodatkowo Microsoft.SecurityInsights/incidents/read. |
| security | SecurityAlert.Read.All w Microsoft Graph do alertów Defender. Profil opcjonalny. |

Role nadaj w możliwie wąskim zakresie. Odczyt obszaru roboczego może objąć dane z wielu subskrypcji. Sprawdź źródła logów, licencje i faktyczne uprawnienia, zanim włączysz zbieranie. Wybranie obszaru w aplikacji nie ogranicza uprawnień nadanych w Entra i Azure. Do kolektorów nie jest potrzebna rola Global Administrator ani uprawnienia zapisu.

## 4. Instalacja i konfiguracja

Dla działającego urządzenia w wersji 0.2.0 przejdź najpierw do rozdziału 6. Instalator przewiduje czysty host DGX OS ARM64 z Pythonem 3.12. Przed instalacją przeczytaj docs/01-SPARK.md. Zawiera procedury dostępu administracyjnego, certyfikatów, szyfrowania dysku, sieci, zapory i lokalnego modelu. Po rozpakowaniu pracuj w katalogu głównym repozytorium ZenWatchtower.

```bash
sha256sum --quiet -c SHA256SUMS
```

Zainstaluj zatwierdzone PowerShell 7.5 lub nowsze w systemowej ścieżce. Wariant z rozdziału 01 pobiera do lokalnego pliku archiwum 7.6.10 ARM64 i sprawdza jego sumę przed rozpakowaniem. Pakiet aplikacji nie zawiera środowiska PowerShell, wag Qwen ani obrazów kontenerów. Wymagane są systemd-creds oraz obsługa LoadCredentialEncrypted przez systemd.

Po wykonaniu bin/install i przygotowaniu sejfu z rozdziału 01, przed pierwszym uruchomieniem usług wprowadź profil Microsoft z prywatnej konsoli. Poniższe polecenie zakłada, że administrator przygotował własny plik w /root/zen-site.json.

```bash
cd /opt/watchtower
sudo bin/enrol-ms /root/zen-site.json
```

- W trybie certificate zarejestruj certyfikat publiczny w Entra. Przygotuj na chronionym nośniku zabezpieczony hasłem PFX z kluczem RSA o długości co najmniej 2048 bitów. Właścicielem pliku ma być root, a tryb dostępu to 0600. Program poprosi o ścieżkę i hasło.
- W trybie secret podaj wartość sekretu w ukrytym polu konsoli i wpisz termin wygaśnięcia w UTC w formacie YYYY-MM-DD HH:MM. Aplikacja używa zadeklarowanego terminu. Zweryfikuj go w Entra.
- Zaszyfrowany plik /etc/watchtower/ms.cred jest związany z kluczem hosta. Zadbaj o szyfrowanie dysku, kontrolę dostępu root i procedurę ponownej rejestracji po wymianie urządzenia. Wyłącz nagrywanie sesji, zrzuty pamięci oraz transkrypcję PowerShell dla tego procesu. Nie przekazuj poświadczeń jako argumentów poleceń.

Po przygotowaniu zapory i certyfikatów z rozdziału 01 wykonaj sudo bin/unlock. Otwórz panel przez mTLS. W Microsoft tenant sprawdź profil, potwierdź GUID i zapisz. Sprawdź uprawnienia lokalne i dostęp do źródeł.

```bash
sudo bin/check-ms
sudo wt discover
```

Ustaw archiwum w Storage. Wybierz Discover sources and plan, sprawdź wyniki, luki, czas ostatnich zdarzeń i liczbę rekordów. Zatwierdź przez Activate plan. Jeśli planowanie się nie powiedzie, uruchom sudo wt plan i sprawdź kody odpowiedzi. Polecenie tworzy nowego kandydata. Nie uruchamiaj go równolegle z planowaniem w panelu. Porównaj stan w Overview, sudo wt status i Grafanie z konsolą źródłową.

Po restarcie urządzenia operator musi ponownie uruchomić sudo bin/unlock. Przy wymianie poświadczeń tych samych aplikacji powtórz bin/enrol-ms i zrestartuj watchtower-ms.service. Zmiana zakresu, klienta lub źródeł wymaga ponownego zatwierdzenia planu zgodnie z docs/02-TENANT.md.

## 5. Sentinel i praca analityka

Cykliczny odczyt incydentów działa przez REST. Nowy lub aktywny incydent High otwiera sprawę P3, a Medium sprawę P2. Zamknięcie incydentu w Sentinel pozostawia lokalną decyzję analitykowi. Alerty Defender służą jako kontekst.

Opcjonalny Sentinel MCP wymaga skonfigurowania mcp_workspace, uprawnień do Sentinel data lake i krótkotrwałego delegowanego tokenu uzyskanego przez zatwierdzonego klienta organizacji. Aplikacja nie pozyskuje automatycznie tokenu użytkownika. Agent Investigator może poprosić o podsumowanie. Operator wykonuje na prywatnej konsoli polecenie sudo wt mcp z identyfikatorem otwartej sprawy użytkownika, sprawdza widoczne zapytanie i zatwierdza odczyt. Do usługi Microsoft trafiają identyfikator użytkownika i zakres czasu. Program zapisuje wyłącznie liczniki sukcesów, niepowodzeń i krajów z 30 dni oraz informacje o źródle. Sprawa wraca do analizy. Brak uprawnień, zmiana wersji sprawy lub nierozpoznany format odpowiedzi przerywa operację. Podstawowe zbieranie działa bez MCP.

## 6. Migracja z 0.2.0

1. Przetestuj całą procedurę na kopii. Zaplanuj przerwę. Na starym systemie wykonaj bin/lock, utwórz zaszyfrowaną kopię przez bin/backup i sprawdź jej odtwarzanie. Zachowaj osobno oryginalny system i archiwum historyczne. Przygotuj odtworzony katalog danych 0.2.0 wraz z plikami SQLite, plikami towarzyszącymi i master.wrap na szyfrowanym nośniku.
2. Na czystym systemie zainstaluj 0.3.0. Zatrzymaj się po bin/install, przed inicjalizacją nowego sejfu. Usługi muszą być zatrzymane. Użyj poniższego przykładu z prawdziwym identyfikatorem katalogu. Katalog docelowy migracji musi być nowy.

```bash
cd /opt/watchtower
sudo bin/migrate-020 /mnt/recovery/var/lib/watchtower /var/lib/watchtower-import TENANT_GUID
```

3. Program pyta o dotychczasowe hasło sejfu. Sprawdza identyfikatory tenanta oraz integralność kopii baz. Porównaj wyświetlone liczby spraw, zdarzeń, zadań i dowodów ze stanem sprzed migracji. Zachowane są użytkownicy, MFA, dane spraw, kolejki, profile zachowań i klucz historii. Program pomija stary plan i sesje oraz usuwa z kopii poświadczenia SSH pośrednika. Wyłącza Teams, Jira i FortiGate do ponownego przeglądu.
4. Zabezpiecz istniejący katalog docelowy. Na czystym hoście zastąp pusty katalog /var/lib/watchtower sprawdzoną kopią z /var/lib/watchtower-import. Ustaw właściciela wtbox:wtbox, tryb katalogu 0700 i plików 0600. Nie kopiuj plików aktywnego planu. Nie wykonuj bin/unlock init na przeniesionym sejfie.
5. Odtwórz certyfikaty i konfigurację hosta. Przygotuj nowe rejestracje aplikacji, wykonaj bin/enrol-ms i bin/unlock. Sprawdź dostęp do historii oraz kolejkę powiadomień. Zatwierdź nowy plan. Włącz ponownie tylko sprawdzone integracje. Wyłączone Teams zapisuje podglądy, których później nie wysyła automatycznie.
6. Zweryfikuj ciągłość zdarzeń i obsłuż ewentualne luki. Po odbiorze wycofaj stare zaufanie SSH i zbędne uprawnienia w Azure. Program nie usuwa żadnej zdalnej maszyny. W razie wycofania zatrzymaj nową instalację i odtwórz spójny poprzedni system. Nie uruchamiaj obu wersji równocześnie na tym samym zbiorze danych.

## 7. Testy przed podłączeniem produkcji

Na oddzielnej, nieprodukcyjnej kopii pakietu z Pythonem 3.12 i PowerShell wykonaj poniższe polecenia. Test modelu używa lokalnego portu 18080. System testowy nie wymaga konta Microsoft.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
bash bin/test-local
```

Kod 2 oznacza pominięcie testu i konieczność weryfikacji na docelowym systemie. Sprawdź docs/test-results.txt oraz docs/05-VALIDATION.md. W pilotażu potwierdź działanie gniazda Unix, rozdział kont systemowych, odczyt z testowego tenanta, poprawność danych w godzinach szczytu, reakcję na odebranie uprawnień i awarię modelu, ponowienie po błędzie, odtwarzanie danych oraz rotację certyfikatu. Nie opieraj monitoringu wyłącznie na tej wersji przed odbiorem.

## Dokumentacja

W pakiecie znajdują się rozdziały techniczne 01–05 i zrzuty panelu na danych syntetycznych. Dodatkowe odniesienia do dokumentacji Microsoft obejmują [uwierzytelnianie aplikacji](https://learn.microsoft.com/en-us/graph/auth-v2-service), [certyfikaty](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials), [Log Analytics](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api), [Sentinel REST](https://learn.microsoft.com/en-us/rest/api/securityinsights/incidents/list), [Sentinel MCP](https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-data-exploration-tool) i [PowerShell na ARM](https://learn.microsoft.com/en-us/powershell/scripting/install/powershell-on-arm).
