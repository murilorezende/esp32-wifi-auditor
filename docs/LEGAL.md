# Aviso legal e de uso responsável

Esta ferramenta transmite frames de **deauthentication** 802.11. Isso interrompe,
de propósito, a conexão de dispositivos ao ponto de acesso alvo. É um ataque de
negação de serviço (DoS) de camada 2.

## Só use se TODAS as condições abaixo forem verdadeiras

1. A rede alvo é **sua**, ou você tem **autorização por escrito** do dono para testá-la.
2. O teste ocorre em ambiente **controlado** (sua casa, seu laboratório), sem afetar
   terceiros ou serviços críticos no raio de alcance.
3. Você entende e aceita a responsabilidade legal pelo uso.

## É ilegal

Operar bloqueadores/interferir em redes de terceiros é infração no Brasil
(regulação da **ANATEL**; Lei Geral de Telecomunicações, **Lei nº 9.472/1997**) e
em praticamente todos os países. Dependendo do caso, pode configurar crime.
Fazer deauth contra redes que você não controla **não** é "pesquisa" — é ataque.

## Finalidade do projeto

Entender, em laboratório, **por que** o deauth clássico funciona e **como se
defender**: habilitar **802.11w (Protected Management Frames / PMF)**, preferir
**WPA3**, monitorar quedas anômalas, etc. O objetivo é deixar a *sua* rede mais
resiliente — não derrubar a dos outros.

Os autores não se responsabilizam por uso indevido.
