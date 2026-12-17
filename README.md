# haproxy-crds

Übersetzt HAProxy-Konfigurationen in Istio-CRDs (`networking.istio.io/v1`), damit einzelne HAProxy-Instanzen durch das Istio-Ingress-Gateway ersetzt werden können. Das Tool schreibt nur YAML-Dateien und einen Bericht. Die Ressourcen wendet man selbst mit `kubectl` an, die DNS-Umstellung gehört nicht zum Projekt.

## Aufruf

```bash
uv run main.py <ordner>                      # alle Instanzen
uv run main.py <ordner> --only shop,lb2      # nur diese Instanzen
uv run main.py <ordner> --list               # gefundene Instanzen anzeigen
kubectl apply -f out/shop
```

Jeder Unterordner von `<ordner>` mit mindestens einer `.cfg`-Datei ist eine HAProxy-Instanz. Alle `.cfg`-Dateien eines Ordners werden zusammen gelesen, `haproxy.cfg` zuerst, danach alphabetisch. Map-Dateien (z. B. `hosts.map`) liegen im selben Ordner. Ein Pfad wie `/usr/local/etc/haproxy/hosts.map` in der Konfiguration wird über den Dateinamen aufgelöst.

```text
configs/
├── monitoring/   haproxy.cfg, backends.cfg, hosts.map
└── shop/         haproxy.cfg
```

`examples/` enthält zwei Instanzen: `monitoring` aus dem Repo `haproxy-monitoring` und `shop` mit ACLs, TLS, Cookies und Fällen, die sich nicht übersetzen lassen.

| Option | Standard | Bedeutung |
| --- | --- | --- |
| `--only` | alle | kommagetrennte Instanznamen |
| `--out` | `out` | Ausgabeordner, darin ein Ordner pro Instanz |
| `--namespace` | `haproxy-migration` | Namespace aller erzeugten Ressourcen |
| `--gateway-selector` | `istio=ingressgateway` | Labels der Ingress-Gateway-Pods |
| `--gateway-namespace` | `istio-ingress` | Namespace des Gateways, dort müssen TLS-Secrets liegen |
| `--http-port`, `--https-port` | `80`, `443` | Service-Ports des Ingress-Gateways |
| `--host-suffix` | `haproxy.internal` | Suffix der internen Hosts `<backend>.<instanz>.<suffix>` |

## Ausgabe

Pro Instanz entsteht `out/<instanz>/`:

| Datei | Inhalt |
| --- | --- |
| `00-namespace.yaml` | Namespace mit `istio-injection: disabled` |
| `10-serviceentries.yaml` | ein ServiceEntry pro verwendetem Backend, die Server als Endpunkte |
| `20-destinationrules.yaml` | Load Balancing, Connect-Timeout, Outlier Detection und TLS zum Backend |
| `30-gateways.yaml` | ein Gateway pro Frontend |
| `40-virtualservices.yaml` | ein VirtualService pro Host, dazu `*` für das Default-Backend |
| `REPORT.md` | was nicht oder nur mit Abweichung übersetzt wurde und was vor dem Anwenden zu tun ist |

Das Tool überschreibt nur diese Dateien, andere Dateien im Ordner bleiben liegen.

Die Backend-Server laufen weiter außerhalb des Clusters. Jedes Backend bekommt einen ServiceEntry (`MESH_EXTERNAL`, `resolution: DNS` bzw. `STATIC` bei reinen IP-Adressen) mit einem künstlichen Host wie `api.shop.haproxy.internal`, auf den die VirtualServices zeigen. Mehrere Server mit derselben Adresse werden zu einem Endpunkt zusammengefasst, ihre Gewichte addiert.

## Was übersetzt wird

| HAProxy | Istio |
| --- | --- |
| `bind` ohne `ssl` | Gateway-Server HTTP auf `--http-port` |
| `bind ... ssl crt <pem>` | Gateway-Server HTTPS mit `credentialName: <instanz>-<pem-name>`, `ssl-min-ver` als `minProtocolVersion` |
| `http-request redirect scheme https unless { ssl_fc }` | `tls.httpsRedirect` am HTTP-Server |
| `use_backend X if <acl>` in Reihenfolge, `default_backend` | VirtualService-Routen in gleicher Reihenfolge, Default als letzte Route |
| `use_backend %[...,map(datei,default)]` auf Host oder Pfad | eine Route pro Map-Eintrag |
| ACL `hdr(host)`, `hdr_dom(host)`, `hdr_end(host) .domain` | VirtualService-Hosts, Wildcards als `*.domain` |
| ACL `path`, `path_beg`, `path_end`, `path_reg`, `path_dir`, `path_sub` | `uri` exact, prefix oder regex |
| ACL `method`, `hdr(<name>)` | `method`, `headers` |
| UND, ODER (`\|\|`), anonyme ACLs `{ ... }` | Kombination in `match` |
| `http-request`/`http-response` `set-header`, `add-header`, `del-header` ohne Bedingung | `headers.request` / `headers.response` der Route |
| `server host:port weight N` | ServiceEntry-Endpunkt mit Gewicht |
| `balance roundrobin`, `leastconn`, `random`, `source`, `hdr(x)`, `url_param` | `loadBalancer` |
| `cookie NAME insert ...` | `consistentHash.httpCookie` |
| `timeout connect` | `connectionPool.tcp.connectTimeout` |
| `timeout server` | `timeout` der Route |
| `retries`, `retry-on` | `retries.attempts`, `retries.retryOn` |
| `check`, `inter`, `fall`, `rise`, `option httpchk` | `outlierDetection` |
| `server ... ssl verify none sni str(x)` | `tls.mode: SIMPLE`, `insecureSkipVerify`, `sni` |

`defaults`-Sektionen werden vererbt, auch über Dateigrenzen und mit `from <name>`. `listen`-Sektionen gelten als Frontend und Backend in einem.

## Grenzen

`REPORT.md` listet jede Abweichung mit Datei und Zeile. Die wichtigsten:

- Aktive Health-Checks gibt es für externe Ziele nicht. Die Outlier Detection reagiert erst auf Fehler echter Requests, den Check-Pfad fragt sie nicht ab.
- `timeout server` misst in HAProxy Inaktivität, in Istio begrenzt der Route-Timeout die ganze Antwort. Lange Downloads und Streams brauchen einen höheren Wert.
- Negierte Bedingungen (`!acl`, `unless`), `src`, `http-request deny`, Basic Auth über `userlist`, `compression`, Backup-Server und TCP-Frontends werden nicht übersetzt. Lässt das Tool eine `use_backend`-Regel aus, landen deren Anfragen bei der nächsten passenden Regel.
- Cookie-Persistenz wird zu Consistent Hashing. Ändert sich die Server-Liste, landen manche Sessions auf einem anderen Server.
- TLS-Secrets legt das Tool nicht an. Der Bericht nennt den `kubectl create secret tls`-Befehl. Das PEM aus HAProxy muss vorher in Zertifikat und Schlüssel getrennt werden.
- Bedienen zwei ersetzte Instanzen denselben Host (oder beide `*`) auf demselben Gateway-Port, meldet der Bericht einen Konflikt. Das betrifft nur Instanzen, die im selben Lauf übersetzt werden.

## Entwicklung

```bash
uv run pytest
uv run ruff check
uv run pyright
```
