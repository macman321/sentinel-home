# Third-party software and data

## Shipped in this repository

| File(s) | What | Version | Licence |
|---|---|---|---|
| `app/static/vendor/uPlot.iife.min.js`, `uPlot.min.css` | [uPlot](https://github.com/leeoniya/uPlot) charts | 1.6.32 | MIT |
| `app/static/vendor/globe.gl.min.js` | [globe.gl](https://github.com/vasturiano/globe.gl) (bundles three.js and other MIT/ISC/BSD libraries) | 2.46.2 | MIT |
| `app/static/vendor/force-graph.min.js` | [force-graph](https://github.com/vasturiano/force-graph) (bundles d3 modules, ISC/BSD) | 1.52.0 | MIT |
| `app/static/vendor/lucide-sprite.svg` | [Lucide](https://lucide.dev) icons (lucide-static) | 1.61.0 | ISC |
| `app/static/fonts/inter-latin-*.woff2` | [Inter](https://rsms.me/inter/) typeface (Latin subset; file names follow the Fontsource packaging) | | SIL Open Font License 1.1 |
| `app/static/fonts/jetbrains-mono-latin-*.woff2` | [JetBrains Mono](https://www.jetbrains.com/lp/mono/) typeface (Latin subset; file names follow the Fontsource packaging) | | SIL Open Font License 1.1 |
| `app/static/img/earth-dark.jpg` | Night-time Earth texture. Byte-identical to `example/img/earth-dark.jpg` in [three-globe](https://github.com/vasturiano/three-globe) (MIT repository); the picture itself derives from NASA "Blue Marble / Earth at Night" imagery, which NASA publishes without copyright restrictions. | | MIT repository / NASA public imagery |
| `ingest/data/country_centroids.json` | Country centre points from Google's public "countries.csv" dataset | | CC BY 4.0 |
| `ingest/data/goflow2-mapping.yaml` | Field mapping written for this project, for use with goflow2 | | MIT (this project) |

The minified bundles carry their upstream name-and-version banners; the full licence texts are in the linked repositories. Python dependencies are installed from PyPI by
`requirements.txt` and are not shipped here; each has its own licence (Flask BSD-3, Flask-Limiter MIT,
flask-sock MIT, bcrypt Apache-2.0, psutil BSD-3, PyYAML MIT, PyJWT MIT, cryptography Apache-2.0/BSD,
requests Apache-2.0, maxminddb Apache-2.0, Pillow MIT-CMU, zeroconf LGPL-2.1, pytest MIT).

## NOT shipped: you supply these yourself

| What | Why it is not included | How to get it |
|---|---|---|
| GeoIP / ASN database | Database licences require attribution and do not allow blanket redistribution. No MaxMind GeoLite2 file is included. | Set `threat_intel.enabled: true` (with `geoip: true`): the free **DB-IP Lite** database (CC BY 4.0, "IP Geolocation by DB-IP") is downloaded to `data/intel/` on your machine. Or place your own `.mmdb` files there. |
| Threat-intelligence lists | They change daily and have their own terms of use. | Downloaded on your machine when `threat_intel` is on: abuse.ch Feodo Tracker (CC0), abuse.ch URLhaus and ThreatFox (CC0, need a free Auth-Key), Spamhaus DROP (free to use; see Spamhaus's terms), iptoasn.com (PDDL). |
| Map tiles | Tile imagery is copyrighted and served under the provider's terms. No tiles are bundled or cached in the repository. | With `map_tiles.enabled: true` the browser and this machine fetch tiles from Esri's public ArcGIS Online services. Check that your use fits Esri's terms of use; attribution is shown on the map. Without it the globe uses the bundled texture only. |
| JA4+ fingerprint label table | FoxIO publishes it under its own licence. | Optional. If the licence fits your use, save FoxIO's `ja4plus-mapping.csv` as `data/ja4plus-mapping.csv`; labels appear after a restart. The JA4 Zeek package is likewise installed by you (`zkg install zeek/foxio/ja4`). |
| goflow2, Zeek, nmap, tcpdump, Wireshark tools | Separate programs with their own licences (BSD-3, BSD, NPSL, BSD, GPL). | Install them with your system's package manager only if you turn on the integration that needs them. See the README. |
