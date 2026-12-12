# ESP32 Wi-Fi Resilience Auditor

Ferramenta **educacional e defensiva** para avaliar a resiliência da sua própria
rede Wi-Fi contra ataques de **deauthentication** (IEEE 802.11), usando um ESP32.

> ⚠️ **Use apenas em redes que você possui ou tem autorização por escrito para
> testar.** Transmitir deauth contra redes de terceiros é ilegal (no Brasil,
> regulado pela ANATEL / Lei nº 9.472/1997). Leia **[docs/LEGAL.md](docs/LEGAL.md)**.

## O que ela faz

- 🔍 **Scan** de pontos de acesso próximos (SSID, BSSID, canal, RSSI).
- 📡 **Sniffer** em modo promíscuo: conta o tráfego por segundo no canal do alvo.
- 💥 **Deauth controlado** contra um AP selecionado — só depois de um `authorize`
  explícito, para avaliar se a rede resiste ao ataque.
- 🛡️ Foco em **defesa**: entender o ataque para então ativar PMF/802.11w e WPA3.

## Por que isso é defensivo

O ataque de deauth clássico funciona porque os *management frames* do 802.11 não
são autenticados. O objetivo aqui é você **reproduzir o ataque na sua própria
rede, em laboratório**, confirmar a vulnerabilidade e depois **corrigi-la**
(PMF/802.11w obrigatório, WPA3). Com a proteção ativa, os deauth forjados deixam
de funcionar — e é esse o resultado que o projeto quer demonstrar.

## Início rápido

```bash
# 1. Instale o PlatformIO (uma vez)
pip install platformio

# 2. Compile e grave no ESP32
./scripts/flash.sh

# 3. No monitor serial (115200), digite 'help'
```

Guia completo de comandos: **[docs/USAGE.md](docs/USAGE.md)**.

## Estrutura

```
esp32-wifi-auditor/
├── platformio.ini      # configuração de build (board esp32dev)
├── src/main.cpp        # firmware (scan / sniff / deauth / menu serial)
├── scripts/flash.sh    # compila + grava + abre o monitor
├── docs/USAGE.md       # como usar
├── docs/LEGAL.md       # aviso legal e uso responsável
├── LICENSE             # MIT
└── .gitignore
```

## Hardware

- ESP32-DevKitC ou similar (testado em ESP32-D0WD-V3, 4 MB flash).
- Cabo USB de dados.

## Licença

MIT — veja [LICENSE](LICENSE). Sem garantias. Os autores não se responsabilizam
por uso indevido.
