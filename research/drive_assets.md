# Drive assets — master `libminecraftpe.so` folder

Folder: https://drive.google.com/drive/folders/1r_E45_Mta9l49b8hcOi-51CZ_PzrS0a0

Both version folders store a 50 MiB-split archive (`libminecraftpe.zip.1`–`.7`).
Reassembly: `cat libminecraftpe.zip.1 ... .7 > libminecraftpe.zip` then extract
the arm64-v8a `libminecraftpe.so` (handled by `scripts/re/fetch_libs.py`).
The 1.26.60.4 total (342,231,560 B) matches the previously documented 1.26.60
lib size (342,231,392 B) up to zip overhead.

## 1.26.66.1 (anchor)

| part | Drive file ID |
|---|---|
| .1 | `1nqCnhj2SXCLxGa6DNRBfUkLsYtPDh02-` |
| .2 | `1DGsmUEszrtlXTbm8JMdqASWcdGdove4s` |
| .3 | `1gDdiYj-AuMljvJyZ7iyaTflI3hLRBFxA` |
| .4 | `1kU6_wiUXDxI4TyVS7OYNK0KxCFCtnutK` |
| .5 | `1aE5gZ7at35oqwqYSXuB6GqyeYVo5N6HS` |
| .6 | `1Jm42kkkcKrludNYmsvSIPKb4qvXvZTZ_` |
| .7 | `1pGEZkBPcm7OFKV-WPBbVoLF0S1lD3mhR` (27,658,760 B) |

## 1.26.60.4 (cross-version validation)

| part | Drive file ID |
|---|---|
| .1 | `1EmEeAiyLobxKdH3lwsl0lMUhUoyRoh7U` |
| .2 | `19Kgq8ARfxftPypTmkKlutN6j6za-jTN1` |
| .3 | `1-468p4b8xuXEA3mJ3PKvrKsK4J771aL4` |
| .4 | `1zg6BtlRu6te0PCJ8VFGm9Fn4GKPnr-lF` |
| .5 | `1D4x-4_Z0oZnyI6WjIN-_aj2amqvO2Eap` |
| .6 | `1PFijdHNQx1zxc7GRISj1ymrVMLUvknKe` |
| .7 | `1kPh6Hl5PyXdFLrNuqoRCUkKfaCnS0wT9` (27,658,760 B) |

Identified 2026-12-06 via the Drive API listing. The two folders' parts have
identical sizes but different md5 checksums (e.g. part .7:
`9c040d2001d93040d65b1609c4b5dd6c` vs `f4a29a4672f7780c4a8b1482a01fa492`) —
two genuinely different builds. Post-download sha256 of each assembled
`libminecraftpe.so` is recorded by the CI `re-analysis` job into
`build/re/fetched.json` and appended here when verified.
