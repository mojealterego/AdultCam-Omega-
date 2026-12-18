# OBS WebSocket v5 — fault-injection acceptance

## Cel

`tests/test_live_obs_fault_injection.py` sprawdza krytyczny przypadek niejednoznacznego wyniku: OBS wykonuje `StartStream`, po czym połączenie WebSocket zostaje zerwane przed dostarczeniem odpowiedzi. Test używa rzeczywistego lokalnego transportu WebSocket v5 i procesu FastAPI, ale partnerem protokołu jest deterministyczny serwer symulacyjny na `127.0.0.1`.

## Niezmienniki

1. Po wysłaniu komendy i utracie odpowiedzi wynik akcji ma status `UNKNOWN`, a nie `SUCCEEDED`.
2. Po restarcie aplikacji trwały rekord `UNKNOWN` pozostaje blokadą kolejnego `StartStream`.
3. Uzgodnienie wymaga jawnego nagłówka operatora `X-AdultCam-Confirm: I_APPROVE` i odczytu bieżącego stanu OBS.
4. Uzgodnienie nie wysyła ponownie `StartStream`; pojedynczy intent pozostaje pojedynczym poleceniem.
5. Odpowiedź i panel nie ujawniają klucza RTMP ani wewnętrznych danych odpowiedzi OBS.
6. Nawet przy lokalnie potwierdzonym stanie OBS pole `platform_delivery` pozostaje `UNVERIFIED`.

## Uruchomienie

```bash
python -m pytest -q tests/test_live_obs_wire.py tests/test_live_obs_fault_injection.py tests/test_stream_safety.py tests/test_database_recovery.py
```

Test nie łączy się z usługą zewnętrzną, nie publikuje transmisji i nie stanowi dowodu odbioru na platformie ani akceptacji fizycznej instalacji OBS. Produkcyjny release gate nadal wymaga rzeczywistych, niezależnie zweryfikowanych dowodów.