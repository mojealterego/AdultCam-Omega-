# Roadmap AdultCam Ω — od lokalnego MVP do systemu operacyjnego

## Stan bazowy: 2026-10-13

`v0.1.0 / LOCAL_MVP` — backend FastAPI, SQLite, responsywny panel PL, statusy ręczne, walidacja operatora, sesje, kolejka akcji OBS, protokół OBS WS v5, lokalna księga, plan 10 h / 30 dni, logi zdarzeń i testy. Nie jest to potwierdzenie działania żadnej platformy dla dorosłych.

### P0 — zamknięcie bezpieczeństwa i obsługi OBS

**Do wykonania:** rzeczywisty test OBS 5.x (zawiera Start/Stop/Status), wyspecyfikowane zachowanie dla restartów, `UNKNOWN` i utraty sieci, test awaryjnego zatrzymania, analiza współbieżności, schema migrations, rozsądna retencja logów, opcjonalny login lokalny z blokowaniem prób. Rozdzielenie `operator_self_attestation` od dowodu faktycznej weryfikacji wykonawców.

**Definition of Done:** testy E2E na rzeczywistym OBS; brak nieautoryzowanego Start; brak podwójnej emisji przy ponownym zatwierdzeniu; status `SUCCEEDED` wyłącznie przy faktycznie potwierdzonym stanie transmisji.

### P1 — wykonawcza architektura platform

**Do wykonania:** katalog kanonicznych sieci, deduplikacja white-label, badania regulaminów i geoblokad, capability registry, autorzyzowane konektory platform public-read/API/browser, monitor statusu z kontrolą częstotliwości i dowodami, brak nieudokumentowanych wywołań.

**Definition of Done:** co najmniej dwa sprawdzone adaptery publicznych odczytów z kompletnymi testami ograniczeń; osobno zweryfikowany adapter do zmian konta, jeśli platforma umożliwia i użytkownik autoryzuje.

### P2 — multistream i prywatne sesje

**Do wykonania:** macierz kanałów RTMP/OBS, unikalne klucze wyłącznie w vault, routing scen, wykluczenia z transmisji prywatnej, atomiczne przejścia, zapasowa sieć/enkoder, detektor opóźnienia, safe-stop, reconciliation po restarcie.

**Definition of Done:** kontrolowany test z przynajmniej dwoma platformami dopuszczającymi multi-stream; prywatne przejście wyklucza niedozwolony kanał publiczny, ze zdarzeniem receipt.

### P3 — prywatność i moderacja

**Do wykonania:** maskowanie twarzy lokalnie z przejściem awaryjnym do pełnego zakrycia, neutralizacja tła i danych EXIF, znaki wodne i audit, legalne ograniczenia regionalne, reguły krajowe i uprawnienia w zespołach.

**Definition of Done:** real-device test dwóch twarzy, okluzji, utraty śledzenia, zmiany kamery, słabego światła, awarii procesu. Fail-closed sprawdzony na strumieniu wideo. Geoblokada nie prezentowana jako gwarancja anonimowości.

### P4 — OBSERVABILITY / CRM / FINANCE

**Do wykonania:** uprawnione importy transakcji, jednostki tokenów i kursy z datą dowodów, KPI per platforma, przychód/h, retencja, opt-in CRM, powiadomienia i blokady powtórzeń, testy eksperymentów, anonimowe raporty.

**Definition of Done:** metryki rekoncyliowane z autoryzowanymi raportami; wypłaty bez zgody/receipt nieoznaczane jako wykonane; nie ma niezamówionych wiadomości do odbiorców.

### P5 — OMEGA Control Plane / MCP

**Do wykonania:** OIDC/RBAC, token-scoped MCP z `read-only` default, narzędzia agentowe z jawnie ograniczonym zakresem, approval-gate według klas R0–R6, kolejka z leasingiem/idempotencją, durable receipts, mTLS w komunikacji, metryki zdrowia.

**Definition of Done:** testy polityk przeciw prompt injection i spoofingowi narzędzi; agent nie inicjuje transmisji ani wiadomości bez weryfikowalnej zgody operatora; każdy wykonany krok ma receipt.

### P6 — Android / mobile / release

**Do wykonania:** secure mobile operator UI/PWA lub natywna aplikacja, połączenie HTTPS/OIDC do kontrolera, biometria i bezpieczny sekret store, odporność na rozłączenia, QA na Samsung S24 Ultra, CI, SBOM, zależności, podpisywane wydania i rollback.

**Definition of Done:** testy na telefonie, skan bezpieczeństwa, zewnętrzny audyt, wdrożenie staging i dopiero potem produkcja.

## Bramy globalne

`OBJECTIVE → EVIDENCE → PLAN → ACTION_INTENT → POLICY_GATE → ADAPTER → RECEIPT → AUDIT → METRICS`

Nie łącz zewnętrznych platform i nie aktywuj płatnych automatyzacji bez zgody, wiarygodnych warunków regulaminowych i minimalizacji danych osobowych. Każdy milestone można zaakceptować tylko na podstawie testów i obserwacji działania, nie deklaracji agenta.


## Postęp P0 w wersji 0.2.0 (13.10.2026)

- **Zrobiono i sprawdzono lokalnymi testami:** atomowe zatwierdzanie/odmowa równoległej operacji, exact-match RTMP(S), weryfikacja OBS auth, preflight, brak automatycznego retry, `FAILED` vs `UNKNOWN`, trwałe `UNKNOWN` i uzgodnienie, awaryjny STOP, mechanizm anulowania operacji, ręczna kontrola dryfu, ochrona Host i sanitizacja JSON.
- **Test przewodowy:** in-process OBS v5 mock z prawdziwym lokalnym socketem WS (challenge/response), pełne Start/Status/Stop.
- **Nie zrobiono:** testów przeciw prawdziwemu OBS/RTMP, autoryzowanego API platformy, automatycznych health probes, testów awaryjnego zabezpieczenia wideo, mobilnego zdalnego OIDC/TLS, niezależnej weryfikacji wszystkich uczestników, polityk prywatnych pokoi.
- **Status P0:** PARTIAL — nie nazywać P0 zamkniętym przed real-device E2E, testami bezpieczeństwa i testem transmisji za zgodą na kontrolowanym kanale testowym.

### Następny wycinek implementacyjny 0.3.0

1. Kontrolowany test na instalacji OBS Studio v5 z lokalnym prywatnym serwerem RTMPS lub testowym ingestem — dołączenie potwierdzenia startu oraz odbioru w środowisku testowym, bez publicznej transmisji.
2. Zewnętrzny odczyt telemetrii z oficjalnego, zatwierdzonego API konkretnej platformy, z ograniczeniami ilości zapytań i podpisaną zgodą właściciela.
3. Wdrożenie automatycznego monitora awarii/heartbeat z limitem obciążenia, deduplikacją incydentów i bezpiecznym odzyskiwaniem.
4. Bezpieczny dostęp Android → lokalny komputer z OBS: OIDC + HTTPS/mTLS, odrębne role operatorów i unieważnialne poświadczenia.
5. Ochrona obrazu w stylu fail-closed z testem utraty śledzenia twarzy; wymusić działanie ochrony *przed* zezwoleniem na START.

## Postęp 0.3.0 — monitoring OBS i bezpieczny zdalny dostęp operatorski

- **Zrealizowano lokalnie:** ograniczony odczytowy monitor OBS, durable incydenty, idempotentne alarmy, `RECOVERY` przy wykrytej awarii, możliwość uruchomienia jednego workera z interwałem, API incydentów, wizualizacja w panelu, negatywny rejestr zewnętrznych integracji (`MANUAL_ONLY`), dokumentacja tunelu SSH Android → lokalny backend.
- **Testy:** `tests/test_monitor.py` oraz dotychczasowe regresje.
- **Nie zrealizowano:** real-device OBS/RTMPS E2E, niezależne potwierdzenie odbioru, konektory platform, OIDC/RBAC, powiadomienia zewnętrzne, mechanizm maskowania fail-closed, zabezpieczone środowisko produkcyjne.
- **Następna bramka 0.4.0:** przeprowadzić testy na prawdziwym OBS i prywatnym odbiorniku, wdrożyć kontrolowaną warstwę mobilnego OIDC/TLS, rozdzielić role, dodać autoryzowany adapter odczytowy jednej platformy dopiero po weryfikacji aktualnego API i regulaminów.

## Postęp 0.4.0 — kontrolowany odbiór i świadome RECOVERY (13.10.2026)

**Zaimplementowano i przetestowano lokalnie:**
- Regresję bezpieczeństwa `RECOVERY → LIVE_PUBLIC`: odczyt OBS nie uruchamia już automatycznego wznowienia.
- Potwierdzane przez człowieka przywrócenie sesji z weryfikacją stanu, celu, wcześniejszego START i audytem.
- Ograniczenie nieszyfrowanego RTMP do loopback; zdalny stream target tylko RTMPS.
- Rzeczywisty test przyjęcia syntetycznych klatek przez lokalny odbiornik FFmpeg oraz tryb testowy operatora OBS.
- Instrukcję dowodową prywatnego OBS RTMP oraz aktualizację UI i CI.

**Nie zrealizowano / niezweryfikowano:** rzeczywistej instalacji OBS,
uprawnionego odbiorcy na platformie, RTMPS E2E, zewnętrznego API,
OIDC/TLS/RBAC, fail-closed ochrony obrazu, testu Samsung S24 Ultra.
Wersja 0.4.0 nie zamyka globalnego P0 i nie jest produkcyjna.

**Następny priorytet 0.5.0:** weryfikowalny test prawdziwej instalacji OBS i odbiorcy RTMPS;
bezpieczna zdalna uwierzytelniona konsola wielooperatorska (OIDC/RBAC),
a następnie autoryzowany adapter odczytowy konkretnej platformy
po potwierdzeniu jej aktualnych zasad i uprawnień.

## Status 0.5.0 — bezpieczeństwo API i bramka testu prawdziwego OBS (13.10.2026)

**Wykonane w kodzie:** opcjonalny weryfikator JWT OIDC z ograniczonym JWKS,
role i autoryzacja odczyt/zapis oraz admin-only księga/oświadczenia. Dodano
procedurę weryfikacji fizycznego OBS: przed uruchomieniem testu kontrola
aktywności, syntetycznej sceny, fałszywego klucza i docelowego loopback RTMP.
Dostarczono testy regresyjne oraz dokumentację dla bezpiecznego Android SSH.

**Bramka NIEZAMKNIĘTA:** prawdziwy OBS nie był osiągalny podczas implementacji;
brak realnego testu przyjęcia RTMPS przez niezależny ingest, fizycznego S24 Ultra,
prawdziwego dostawcy OIDC, UI OAuth PKCE, kontroli mTLS/HTTPS, jawnie
zaakceptowanego konektora platformy, ochrony wideo i audytu wydania.

**Priorytet 0.6.0:** produkcyjny browser OIDC authorization-code + PKCE/BFF,
autoryzacja i rozliczalność per operator, procedura RTMPS E2E na sprzęcie,
pierwsza certyfikowana integracja platformy (odczyt i evidence/receipts),
a dopiero potem wielokanałowe prowadzenie transmisji.

## Postęp 0.6.0 — OIDC browser, osobne sesje operatorów i test TLS RTMPS

**Zrobione w kodzie:** web Authorization Code + PKCE, tokeny weryfikowane
JWT RS256, nonce/state/cookie, sesje SQLite 15 minut, CSRF, jawne role,
wylogowanie i unieważnianie sesji admina, hermetyzacja danych finansowych,
Caddy HTTPS config i instrukcja zdalna. Test realnej transmisji syntetycznej
RTMPS z TLS i certyfikatem lokalnym; brak nagrania i zewnętrznej usługi.

**Bramki pozostające OPEN:** instalacja OBS operatora, prawdziwy odbiorca
RTMPS pod kontrolą użytkownika, prawdziwy IdP, live mobile S24 Ultra,
przegląd penetracyjny i rate limiting, źródłowe weryfikacje uczestników,
konkretne adaptery platform, fail-closed ochrona twarzy. Globalny priorytet
P0 nadal częściowy; nie zamykać go bez dowodów i testów real device.

**Kolejny etap 0.7.0:** test OBS Studio ↔ kontrolowany zaufany RTMPS,
bezpieczne per-platform adapters read-only i potwierdzenia odbioru,
strumieniowy privacy fail-closed gate oraz twardnienie publicznego ingress.


## Postęp v0.7.0 — odbiór kontrolowany i mechanizmy bezpieczeństwa obrazu

- **Zaimplementowano:** źródła danych własnego odbiornika RTMPS podpisane HMAC, integralność, świeżość, blokowanie replay, katalog dozwolonych odbiorników; osobny rejestr potwierdzeń w SQLite.
- **Zaimplementowano:** opcjonalny interlock sceny OBS przy START oraz wykrywanie dryfu przez monitor, bez automatycznego START/STOP w monitorze.
- **Zaimplementowano:** rzeczywisty strumieniowy filtr RGB24 w trybie pełnego zaczernienia i walidacja prostokątów twarzy w module testowym. Brak detektora, więc nie wolno obiecywać selektywnego maskowania produkcyjnego.
- **Nie zrealizowano:** rzeczywistego testu OBS Studio, zewnętrznych API, potwierdzenia platformy, produkcyjnej anonimizacji z ochroną całego toru transmisji, mobilnych testów urządzeniowych.
- **Następny priorytet 0.8.0:** prawdziwy OBS E2E z infrastrukturą operatora, autoryzowane adaptery serwisów zgodnie z regulaminami oraz kierowanie wieloma wyjściami z rygorem prywatnych sesji; integracja pełnego toru anonimowego obrazu przed testem multistreamingu.

## Wydanie 0.8.0 (14.10.2026)

Przetestowano lokalny fanout syntetycznego wideo do dwóch odbiorników na 127.0.0.1. Dodano trwałe plany tras i blokowanie konfliktów PUBLIC/PRIVATE. Dowód odbioru własnego serwera nie jest potwierdzeniem platformy. Zewnętrzne adaptery, prawdziwy OBS, produkcyjne maskowanie i kontrola pokoi pozostają otwarte.

Kolejny etap 0.9.0: zatwierdzone odczytowe integracje oficjalnych API, testy realnego sprzętu, ochrona wszystkich torów obrazu i pełne rozwiązanie bezpiecznych przejść PRIVATE.

## Wydanie 0.9.0 — 14.10.2026

Dostarczono stały, oficjalny adapter odczytu stanu Twitch (tylko dla treści zgodnych z regulaminem, niepornograficznych) oraz moduł RGB24, który przy niepewnej detekcji nie przekazuje nieprzetworzonej klatki. Zrealizowano testy na atrapach HTTP i syntetycznych klatkach FFmpeg.

**Otwarte:** połączenie z prawdziwą platformą 18+, rzeczywisty OBS, niezależne potwierdzenie obrazu po stronie platformy, działający detektor twarzy i wpięcie toru ochrony przed OBS, bezpieczne PRIVATE/STOP, Samsung Galaxy S24 Ultra, pełne E2E. Status PARTIAL — NOT_PRODUCTION_READY.

**Uzupełnienie 0.9.0:** Chaturbate official owner Stats API — tylko odczyt własnego konta, testy HTTP z fikcyjnymi poświadczeniami. Bez testu live, bez sterowania nadawaniem, bez gwarancji klatek.


## Kamień milowy 1.0.0rc1: przygotowanie do zewnętrznej akceptacji

Utworzono Ed25519/SHA-256 release gate i testy negatywne. Brama produkcyjna wymaga autentycznych dowodów z dziewięciu obszarów oraz zweryfikowanego OIDC/HTTPS.

Nadal otwarte: realny OBS Studio; niezależna telemetria faktycznej platformy; tor anonimizacji obowiązkowo przed OBS; komplet potwierdzeń STOP wszystkich publicznych tras przed PRIVATE; zgody i wieku; Samsung S24 Ultra; audyt bezpieczeństwa i backup/recovery.

Dopóki te warunki nie są potwierdzone, stan wersji 1.0.0 to BLOCKED. Kod 1.0.0rc1 nie jest wydaniem produkcyjnym.

## Faza 1.0.0rc2: uruchomienie bez kont platform

Dodano izolowany tryb OFFLINE_LAB, który blokuje OBS START i odczyty API platform, a także trwały rejestr planowanych kont z jawnie nieskomunikowanym statusem. Operacje lokalne, analityka ręczna i syntetyczne próby FFmpeg mogą być kontynuowane bez zakładania kont.

Wersja 1.0.0 GA pozostaje zablokowana do czasu przeprowadzenia rzeczywistych testów bezpieczeństwa toru wideo, OBS, integracji z autoryzowaną platformą, OIDC/HTTPS i testów urządzeniowych. Sam wpis do katalogu nigdy nie oznacza podłączenia konta.


## Faza 1.1 — rejestr możliwości platform i bramki zgodności (wdrożone na main)

**Wprowadzone:**
- Kanoniczny katalog dostawców rozdziela oficjalnie opisane API/protokoły, obecny typ adaptera, stan konfiguracji, ograniczenia treści i rzeczywistą zdolność do nadawania.
- Dodano domenową funkcję evaluate_broadcast_capability(), która działa bez sieci, domyślnie odmawia nadawania, nie traktuje samej dokumentacji API ani autoryzacji konta jako wdrożonego adaptera.
- Twitch i YouTube są blokowane dla ADULT_EXPLICIT na podstawie ich opublikowanych zasad treści. Nie wolno używać ich API/ingest do kierowania materiałów niezgodnych z tymi zasadami.
- GET /api/platforms/capabilities pokazuje teraz statyczną macierz dostawców także wtedy, gdy żaden read-only token nie jest skonfigurowany. Pole verified_integrations pozostaje 0, a platform_delivery pozostaje UNVERIFIED.
- Dodano testy jednostkowe rejestru i test API w trybie OFFLINE_LAB.
- Dodano dokumenty docs/PLATFORM_CAPABILITY_MATRIX_1_1.md i docs/ANTI_COPY_PROTECTION_ROADMAP_1_1.md; zaktualizowano granicę kontraktu adapterów.

**Nie zrealizowano i nie wolno oznaczać jako gotowe:** automatycznego streamingu do dowolnej platformy; zewnętrznych adapterów nadawczych; DRM Widevine/FairPlay/PlayReady; szyfrowania HLS/DASH; licencjonowanego serwera kluczy; per-viewer forensic watermarkingu; CDN signed cookies/URLs; testów prawdziwego OBS, platform i urządzeń.

**Następny etap:** uruchomić pełny zestaw w CI, naprawić konkretną regresję jeśli logi ją ujawnią, następnie zaprojektować oddzielny media plane dla własnej dystrybucji VOD/live (packager, origin, entitlement, signed playback grants, segment/key delivery) i dodać symulacje wygaśnięcia, odwołania, replay, cache leakage oraz wycieku tokenów. Platform adapter można dodać wyłącznie po osobnej weryfikacji aktualnego API, regulaminu, uprawnienia konta i testu niezależnego odbioru.


### Uzupełnienie fazy 1.1 — granty autoryzacji własnego odtwarzania

- Dodano adultcam/playback_tokens.py: podpisywane HMAC-SHA256 granty związane z assetem, sesją, podmiotem, audience i zakresem hls:read, z maksymalnym TTL 900 s, ścisłą walidacją i obsługą rotacji kluczy kid.
- Dodano testy wygaśnięcia, zmiany payloadu, niewłaściwego assetu/sesji, limitów danych i rotacji kluczy.
- Dodano durable SQLite revocation repository: tabela playback_token_revocations, idempotentne unieważnianie przez JTI, odczyt stanu, sprzątanie wygasłych wpisów oraz audyt zdarzenia bez zapisu bearer tokenu i danych widza.
- Weryfikator obsługuje wstrzyknięty revocation callback i blokuje dostęp zarówno przy unieważnieniu, jak i przy błędzie/niewłaściwej odpowiedzi repozytorium (fail-closed).
- Testy lokalne wycinka: 24 passed (7 testów capability policy + 9 testów playback grantów + 8 testów revocation); py_compile modułów i testów: PASS. Revocation testy wykonano na tymczasowym SQLite harness zgodnym z interfejsem Database; integracja z pełną klasą Database pozostaje do potwierdzenia przez CI.
- Grant pozostaje bearer tokenem: może być odtwarzany do wygaśnięcia, chyba że przyszły endpoint wywoła revocation callback przy każdej autoryzacji. jti nie jest mechanizmem jednorazowego użycia. Moduł nadal nie jest podłączony do API, odtwarzacza, packagera, origin ani CDN.
- CI uruchamia teraz testy capability, playback-token i revocation w osobnym kroku. Pełny pipeline nie ma jeszcze potwierdzonego wyniku green.

