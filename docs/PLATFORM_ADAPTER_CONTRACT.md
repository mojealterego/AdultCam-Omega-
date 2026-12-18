# Granica zewnętrznych adapterów platform — AdultCam Ω 0.3.0

## Stan wykonawczy

AdultCam nie uruchamia zewnętrznych transmisji do dostawców. `GET /api/platforms/capabilities`
i `GET /api/platform-registry` pokazują obecnie statyczny katalog możliwości:
udokumentowane API/protokoły, stan implementacji adaptera oraz ograniczenia treści.
`verified_integrations=0`, `automatic_broadcast_enabled=false`, wszystkie wpisy
mają `broadcast_operations=false` i `platform_delivery=UNVERIFIED`.

Katalog jawnie rozróżnia:
- oficjalnie udokumentowaną możliwość API/ingest,
- adapter rzeczywiście obecny w kodzie,
- read-only status/statystyki,
- ręczną konfigurację, która nie jest konektorem,
- ograniczenia regulaminowe dotyczące kategorii treści.

Twitch udostępnia API odczytu klucza transmisji, ale jego Wytyczne społeczności
zabraniają publikowania treści pornograficznych. YouTube Live udostępnia
RTMPS-ingest przez Live Streaming API, ale zasady YouTube zabraniają treści
jawnie seksualnych przeznaczonych do gratyfikacji seksualnej. W konsekwencji
rejestr blokuje trasę `ADULT_EXPLICIT` do tych platform przed jakimkolwiek
wywołaniem zewnętrznym. Nie należy traktować API ingest jako zgody na treść.

Decyzja domenowa `evaluate_broadcast_capability()` jest tylko funkcją
polityki i nie wykonuje żądań sieciowych. Żaden dostawca nie ma w tym wydaniu
aktywnego adaptera nadawczego.

## Kontrakt przyszłego adaptera

Przed dodaniem adaptera trzeba udokumentować dla konkretnej platformy i operacji:

1. Oficjalną ścieżkę API albo dozwolony sposób autoryzowanego użycia przeglądarki, wraz z aktualnym regulaminem oraz datą odczytu dowodu.
2. Właściciela/autoryzację konta, zakres uprawnień, limit częstotliwości, uprawnienie do transmisji oraz zgodę wszystkich uczestników.
3. Rekord capability: `provider`, `operation`, `capability_state`, `auth_type`, `risk_class`, `terms_evidence`, `verified_at`, `ttl_seconds`, `rate_limit`, `credential_reference` (nigdy jawny sekret).
4. `ActionIntent` z identyfikatorem korelacji, zakresem i zatwierdzeniem operatora dla wszystkich operacji zewnętrznych z zapisem, transmisją i komunikacją z odbiorcami.
5. `ActionReceipt` z `SUCCEEDED`, `FAILED`, `PARTIAL` lub `UNKNOWN`. `SUCCEEDED` tylko na podstawie zaobserwowanego i zweryfikowanego wyniku konkretnego zewnętrznego działania.
6. Oddzielne potwierdzenie odbioru po stronie platformy — **status wyjścia OBS nie jest takim potwierdzeniem**.
7. Testy awarii, limitów, zablokowanych funkcji, wielokrotnych żądań oraz rezygnacji z uprawnień.

## Zakazane skróty

- Nie uruchamiaj automatyzacji kont przez nieudokumentowane prywatne API, obchodzenie CAPTCHA, DRM lub blokad dostępu.
- Nie zapisuj sekretów RTMP ani sesji w SQLite, logach albo repozytorium.
- Nie nadawaj ani nie wysyłaj wiadomości bez weryfikowalnej autoryzacji i niezbędnych zatwierdzeń.
- Nie deklaruj potwierdzonego odbioru na platformie na podstawie `GetStreamStatus` lub danych wpisanych ręcznie.
