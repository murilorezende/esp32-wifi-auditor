# Guia de uso

> Leia [LEGAL.md](LEGAL.md) antes. Use apenas em rede própria ou com autorização.

## 1. Pré-requisitos

- Placa **ESP32** (ex.: ESP32-DevKitC / ESP32-D0WD).
- [PlatformIO](https://platformio.org/) (CLI `pip install platformio`, ou a
  extensão do VS Code).
- Cabo USB de dados.

## 2. Compilar e gravar

```bash
./scripts/flash.sh            # detecta a porta
./scripts/flash.sh /dev/tty.SLAB_USBtoUART   # ou informe a porta
```

Ou manualmente:

```bash
pio run              # compila
pio run -t upload    # grava
pio device monitor -b 115200   # monitor serial
```

## 3. Interface serial (115200 bps)

O firmware abre um menu por texto. Comandos:

| Comando       | O que faz                                                        |
|---------------|------------------------------------------------------------------|
| `scan`        | Lista os APs próximos (índice, SSID, BSSID, canal, RSSI).        |
| `select <#>`  | Escolhe o AP alvo pelo índice mostrado no `scan`.               |
| `sniff`       | Liga o modo promíscuo e conta pacotes/s no canal do alvo.       |
| `authorize`   | Confirma que você é dono/autorizado — **libera** o `deauth`.    |
| `deauth`      | Inicia a emissão de deauth contra o alvo selecionado.           |
| `stop`        | Para `sniff` ou `deauth`.                                        |
| `status`      | Mostra estado atual (alvo, autorização, etc.).                  |
| `help`        | Ajuda.                                                           |

### Fluxo típico de teste na própria rede

```
scan
select 3          # seu roteador
sniff             # observe o tráfego normal (pkt/s)
stop
authorize         # você confirma ser o dono
deauth            # dispositivos de teste devem cair
stop
```

## 4. Como usar isso para DEFENDER a sua rede

Se o deauth derruba seus dispositivos, sua rede está vulnerável ao ataque
clássico. Mitigações:

- Ative **PMF / 802.11w** (Protected Management Frames) no roteador.
- Migre para **WPA3** (ou WPA2/WPA3 com PMF obrigatório).
- Monitore desconexões em massa / quedas anômalas.

Com PMF obrigatório, os frames de deauth forjados passam a ser ignorados — esse
é o resultado que você quer observar depois de reforçar a configuração.

## 5. Observações técnicas

- O TX de frames crus exige sobrepor `ieee80211_raw_frame_sanity_check` (ver
  comentário em `src/main.cpp`), pois o core do ESP32 filtra deauth por padrão.
- O deauth é enviado em broadcast e direcionado ao BSSID; o canal é fixado no
  canal do alvo.
- Nada de credenciais é lido ou armazenado. O firmware não persiste dados na NVS.
