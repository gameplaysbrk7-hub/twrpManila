# TWRP 12.1 para Motorola Moto G35 5G (`manila`)

Árvore de dispositivo e automação de build para gerar um `vendor_boot.img`
genuíno do TeamWin TWRP 12.1 (Android 12.1) para o **Moto G35 5G
(XT2433-2, `manila`, Unisoc UMS9620 / `ums9620_2h10`)**.

O aparelho usa `vendor_boot` v4 com um único fragmento `PLATFORM` (sem
partição `recovery` dedicada e sem fragmento `RECOVERY`). O build produz
somente `vendor_boot.img`; nada é instalado, gravado ou enviado ao aparelho
pelo workflow.

> **Importante:** nenhum arquivo foi gravado no aparelho. Qualquer instalação
> ou flash exige autorização explícita do responsável pelo aparelho.

## Estrutura do repositório

- `device/motorola/manila/` — árvore do dispositivo:
  - `BoardConfig.mk`, `device.mk`, `twrp_manila.mk`, `AndroidProducts.mk`,
    `Android.mk`, `Android.bp`, `recovery.fstab`;
  - `prebuilt/vendor_ramdisk_stock.lz4` e `prebuilt/dtb.img` (payloads stock
    fixados por SHA-256);
  - `recovery/root/` — overlay da raiz de recuperação (serviços Unisoc/Trusty
    `manila-*`, KeyMint/Gatekeeper, touch ChipOne, `init.recovery.*.rc`,
    `prop.default`, `fstab` de first-stage sem AVB);
  - `patches/` e `tools/` — patches estritos do TWRP 12.1, correções Python e
    validadores (`prepare_recovery_ramdisks.py`, `check_vendor_boot.py`,
    `verify_built_vendor_boot.py`);
  - `prepare_sources.sh` — aplica patches e ferramentas com `--fuzz=0`,
    fail-fast e idempotência.
- `scripts/` — testes locais/pré-build (sem geração de bytecode Python).
- `.github/workflows/build-twrp12-manila.yml` — build no GitHub Actions.

`refs/` e `unpacked/` são diretórios locais de reconhecimento e estão no
`.gitignore`; não fazem parte do repositório.

## Workflow de build (GitHub Actions)

O workflow `Build TWRP 12.1 vendor_boot for manila` roda em `ubuntu-22.04` e
é disparado por `workflow_dispatch` ou push na branch `main`. Ele:

1. libera espaço em disco e cria 12 GiB de swap;
2. instala as dependências de build, o `repo` e o JDK 11;
3. sincroniza o manifesto oficial
   `minimal-manifest-twrp/platform_manifest_twrp_aosp` na branch `twrp-12.1`
   com `--depth=1` e `repo sync --fail-fast`;
4. copia `device/motorola/manila` e `scripts/` para a árvore sincronizada;
5. roda os testes de pré-build contra as fontes TWRP 12.1 reais e recusa
   qualquer `__pycache__`/`.pyc`/`.pyo` na árvore do dispositivo;
6. executa `prepare_sources.sh` com `ANDROID_BUILD_TOP` definido;
7. remove metadados de controle de versão (`.repo`/`.git`) para recuperar
   espaço;
8. compila com `lunch twrp_manila-userdebug` e `m vendorbootimage`;
9. valida o `vendor_boot.img` gerado com `check_vendor_boot.py` (layout v4,
   página 4096, cmdline, bootconfig, DTB, LZ4 legado, tabela com um único
   `PLATFORM`) e com `verify_built_vendor_boot.py` (decodifica o ramdisk LZ4
   legado, aplica overlay cpio last-wins e confere binários, serviços,
   arquivos do device, permissões e hashes);
10. publica o artefato `manila-twrp12.1-vendor_boot` contendo
    `vendor_boot.img`, `SHA256SUMS.txt` e `build-info.txt`.

Qualquer falha em qualquer etapa (sync, testes, patches, build, validação ou
coleta do artefato) aborta o job imediatamente, sem publicar artefato.

### Variante de build

Somente `twrp_manila-userdebug` e `twrp_manila-eng` estão disponíveis. Não use
`twrp_manila-user`: `sepolicy/twrp.te` do TWRP 12.1 marca domínios de recovery
como permissivos via `recovery_only()`, o que o AOSP rejeita para
`TARGET_BUILD_VARIANT=user`.

## Decisões técnicas principais

- **Manifesto/versão:** TWRP 12.1 genuíno via
  `minimal-manifest-twrp/platform_manifest_twrp_aosp` (`twrp-12.1`), sem
  OrangeFox/Omni.
- **Ramdisk do vendor_boot:** `BOARD_RECOVERY_IMAGE_PREPARE` extrai o ramdisk
  stock completo (1.129 entradas, LZ4 legado), sobrepõe `recovery/root/`,
  desabilita AVB/ATGC nos `fstab` de first-stage e aplica as correções de
  fronteira.
- **Init e servicemanager:** `init.rc` e `servicemanager.rc` do TWRP 12.1 são
  instalados em `TARGET_RECOVERY_ROOT_OUT` e sobrepõem os arquivos stock; o
  `servicemanager.recovery.rc` stock duplicado é removido (com hash fixado).
- **Boot HAL:** o binário AIDL stock do Android 13 e seu rc/manifest são
  removidos (hash fixado). A implementação HIDL `android.hardware.boot@1.2-impl`
  é compilada pelo próprio TWRP 12.1 e instalada em
  `system/lib64/hw/android.hardware.boot@1.0-impl-1.2.so` pelo módulo phony
  `manila_boot_hal_recovery`; o impl stock Android 13 incompatível (libc++
  mais novo) é removido do ramdisk stock.
- **Serviços Unisoc/Trusty:** `manila-keymint`, `manila-gatekeeper`,
  `manila-rpmbproxy`, `manila-nsproxy`, `manila-tee-rpc` e
  `manila-tsupplicant` usam binários/bibliotecas/firmware stock do manila, com
  `seclabel u:r:recovery:s0`; o Gatekeeper TA fica em
  `vendor/odm/firmware/gatekeeper.elf` e `system/vendor/gatekeeper.elf`.
- **FBE/criptografia:** `TW_INCLUDE_CRYPTO`, `TW_INCLUDE_CRYPTO_FBE`,
  `TW_INCLUDE_FBE_METADATA_DECRYPT`, `TW_FORCE_KEYMASTER_VER` e
  `TW_USE_FSCRYPT_POLICY := 2`, com correções em vold/Keymaster/Decrypt.
  O `prop.default` do recovery fixa `ro.build.version.security_patch=2026-11-01`
  (compatível com o `OS_PATCHLEVEL=202611` do blob de chave de `/metadata`) e
  as bibliotecas stock `libbase.so`/`libc++.so` são copiadas do ramdisk vendor
  stock para `/system/lib64/manila-keymint/`, à frente das libs do TWRP 12.1 no
  `LD_LIBRARY_PATH` dos serviços Unisoc/Trusty.
- **Touch:** `chipone_tddi_spi_ts.ko` é acrescentado a
  `lib/modules/modules.load.recovery` se ausente; `chipone_firmware.bin` e
  `chipone_limit.bin` são empacotados em `system/etc/firmware` e
  `lib/firmware`.
- **Interface:** tema `portrait_hdpi`, densidade 480, brilho
  `/sys/class/backlight/sprd_backlight/brightness` (máx. 2047), temperatura
  `/sys/class/thermal/thermal_zone0/temp`, idioma padrão `pt_BR`, timezone
  `GRNLNDST3`/`GRNLNDDT`.
- **BCB:** o TWRP 12.1 corrigido limpa o BCB diretamente em
  `/dev/block/by-name/misc` (sem serviço `init` concorrente `clear_bcb`).
- **APEX:** o patch `fix_twrp_apex_loop.patch` corrige o `twrpApex.cpp` do
  TWRP 12.1: o tamanho do payload é obtido antes de fechar o descritor (evitando
  `lo_sizelimit = (u64)-1` e `EOVERFLOW` no kernel 5.15), o número real do loop
  livre retornado por `LOOP_CTL_GET_FREE` é usado ao criar o nó e montar o APEX
  (em vez do índice sequencial dos arquivos), e há fallback de montagem EROFS
  quando o payload não é ext4.

## Testes locais

Requerem Python 3.12 (ou compatível), sem escrever bytecode:

```powershell
& 'C:\Users\marcos\AppData\Local\Programs\Python\Python312\python.exe' scripts\test_twrp12_patches.py
& 'C:\Users\marcos\AppData\Local\Programs\Python\Python312\python.exe' scripts\test_manila_ramdisk_prepare.py
& 'C:\Users\marcos\AppData\Local\Programs\Python\Python312\python.exe' scripts\test_verify_built_vendor_boot.py
```

Os testes aceitam dois layouts:

- **local (recon):** `refs/twrp12` e `unpacked/stock` presentes na raiz;
- **CI (AOSP):** `bootable/recovery`, `system/vold` e
  `system/core/reboot/reboot.c` sincronizados; os arquivos stock são lidos do
  `prebuilt/vendor_ramdisk_stock.lz4` fixado por hash.

Os testes cobrem sintaxe Python em memória, higiene da árvore (fim de linha,
marcadores proibidos, tamanho/hash dos prebuilts, ausência de bytecode),
aplicação estrita dos patches, idempotência das ferramentas, simulação de
`BOARD_RECOVERY_IMAGE_PREPARE`, gramática dos arquivos `init` e decodificação
do LZ4 legado/cpio.

## Artefato e segurança

O artefato do GitHub Actions é apenas um `vendor_boot.img` de recovery gerado
e validado offline; o workflow não possui etapa de flash, `adb` ou `fastboot`.
Antes de qualquer uso no aparelho, o SHA-256 publicado em `SHA256SUMS.txt`
deve ser conferido e a instalação exige autorização explícita.
