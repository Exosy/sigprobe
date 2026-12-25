# sigprobe

[English](README.md)

Webhook adresleri herkese açıktır ve sipariş, hesap, yetki değiştirir. Onları koruyan tek şey imza kontrolüdür. Testler ise çoğunlukla yalnız geçerli isteğin kabul edildiğine bakar.

sigprobe diğer yarısını sınar: uç noktana sahte, değiştirilmiş ve bayat istekler gönderir, hangilerinin kabul edildiğini söyler.

```text
$ sigprobe http://localhost:3000/slack/events --scheme slack

http://localhost:3000/slack/events  (slack)

  ok    valid                200  correctly signed delivery
  ok    valid-raw-body       200  correctly signed, unusual whitespace
  ok    reformatted-body     401  body reformatted after signing
  ok    missing-signature    401  no signature header
  ok    empty-signature      401  signature header without a value
  ok    wrong-secret         401  signed with another secret
  ok    empty-secret         401  signed with an empty secret
  ok    tampered-body        401  body changed after signing
  ok    truncated-signature  401  only the start of a valid signature
  FAIL  stale-timestamp      200  valid signature, 10 minutes old
                                  accepted. A captured delivery can be replayed at any time.
  ok    refreshed-timestamp  401  old signature with a new timestamp
  warn  future-timestamp     200  valid signature, one hour in the future
                                  accepted. A delivery dated in the future stays replayable until that time has passed.

10 ok, 1 warning, 1 failure
```

## Kurulum

Python 3.9 ve üstü yeterli, ek paket yok.

```bash
pip install git+https://github.com/Exosy/sigprobe.git
```

## Kullanım

Uygulamanı kendi bilgisayarında geçici bir imza anahtarıyla başlat, aynı anahtarı sigprobe'a ver:

```powershell
$env:SIGPROBE_SECRET = "uygulamayi-baslattigin-anahtar"
sigprobe http://localhost:3000/webhooks --scheme stripe
```

Desteklenen düzenler: `github`, `stripe`, `slack`, `shopify`, `standard` ve kendi HMAC düzenin için `hmac`.

Çıkış kodu 0 ise bütün sahte istekler reddedilmiştir. 1 ise kabul edilmemesi gereken bir istek kabul edilmiştir. 2 ise sonuç çıkarılamamıştır; örneğin uç nokta geçerli isteği de reddediyordur.

Kontrollerin tam listesi ve nasıl düzeltileceği: [docs/cases.md](docs/cases.md) (İngilizce).

## Dikkat

İlk iki istek geçerlidir, yani kodun gerçekten çalışır. Canlı ortamda değil, geliştirme ortamında kullan.

Araç varsayılan olarak yalnız kendi bilgisayarına bağlanır. Başka bir adresi `--allow-host` ile açıkça yazman gerekir. Anahtar ortam değişkeninden okunur ve hiçbir çıktıda görünmez. Yalnız izinli olduğun sistemleri sına.

Lisans: MIT
