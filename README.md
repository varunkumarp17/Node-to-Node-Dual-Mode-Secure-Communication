# Node-to-Node Dual-Mode Secure BLE Communication Architecture

An ESP32-based secure communication system that combines **Bluetooth Low Energy (BLE)** for key exchange with **UART** for encrypted data transfer. The project uses **ECDH** to establish a shared secret between nodes and **AES-128** to protect DHT22 sensor telemetry.

## Overview

This project demonstrates a dual-mode communication approach for ESP32 nodes:

- **BLE:** Used to perform Elliptic-Curve Diffie–Hellman (ECDH) key exchange and establish a shared secret.
- **Key derivation:** The shared secret is used to derive a symmetric session key.
- **UART:** Used to transfer encrypted data between the transmitter (TX) and receiver (RX).
- **AES-128:** Used to encrypt sensor telemetry at the TX node and decrypt it at the RX node.
- **DHT22:** Provides temperature and humidity readings for the telemetry data.

The cryptographic operations are implemented using the **mbedTLS** library.

## Key Features

- N-to-N dual-mode communication architecture using ESP32 nodes.
- BLE-based ECDH key exchange between transmitter and receiver nodes.
- Shared-secret establishment and symmetric session-key derivation.
- AES-128 encryption and decryption using mbedTLS.
- DHT22 sensor telemetry transfer over UART.
- Separation of transmitter and receiver firmware.

## System Architecture

The system separates key establishment from encrypted data transport.

1. ESP32 nodes use BLE to perform ECDH key exchange.
2. Both sides derive a common symmetric session key from the shared secret.
3. The TX node reads DHT22 sensor data.
4. The TX node encrypts the telemetry using AES-128.
5. The encrypted payload is sent to the RX node over UART.
6. The RX node decrypts the received payload using the corresponding session key.

### Communication Flow

```text
        BLE: ECDH key exchange
   +----------------+     +----------------+
   |  ESP32 TX Node |<--->|  ESP32 RX Node |
   +----------------+     +----------------+
          |                       ^
          |                       |
   Read DHT22 data                |
          |                       |
   Derive/use session key         |
          |                       |
     AES-128 encrypt               |
          |                       |
          +---- UART: ciphertext -+
                                  |
                           AES-128 decrypt
                                  |
                           Recovered telemetry
```

## Repository Structure

```text
Node-to-Node-Dual-Mode-Secure-Communication/
├── Circuit diagram.png
├── Flow Chart.png
├── State Machine.png
├── uart_aes_TX/
│   ├── CMakeLists.txt
│   ├── README.md
│   ├── main/
│   │   ├── CMakeLists.txt
│   │   ├── main.c
│   │   ├── dht22.c
│   │   └── dht22.h
│   └── ...
└── uart_aes_RX/
    ├── CMakeLists.txt
    ├── README.md
    ├── main/
    │   ├── CMakeLists.txt
    │   └── main.c
    └── ...
```

## Hardware

- ESP32 development boards for the transmitter and receiver nodes.
- DHT22 temperature and humidity sensor.
- UART connection between the TX and RX nodes.
- Connections and wiring as shown in `Circuit diagram.png`.

> Confirm the UART pin assignments, sensor pin assignment, and board variants against the circuit diagram and firmware before wiring the hardware.

## Software and Technologies

| Component | Purpose |
|---|---|
| ESP32 | Embedded communication nodes |
| C | Firmware development |
| ESP-IDF | Project build and firmware environment |
| BLE | ECDH key exchange |
| UART | Encrypted data transport |
| mbedTLS | Cryptographic operations |
| ECDH | Shared-secret establishment |
| AES-128 | Telemetry encryption and decryption |
| DHT22 | Temperature and humidity sensing |

## Firmware Projects

The repository contains two separate firmware projects:

- **`uart_aes_TX/`** — Transmitter-side firmware. Reads DHT22 telemetry, participates in the key-establishment process, encrypts the data, and sends the encrypted payload over UART.
- **`uart_aes_RX/`** — Receiver-side firmware. Participates in key establishment, receives the encrypted UART payload, and decrypts it.

Each directory contains its own ESP-IDF project configuration. Refer to the README inside each project directory for project-specific build instructions.

## Build and Flash

The TX and RX firmware are maintained as separate ESP-IDF projects.

1. Install and configure ESP-IDF for your ESP32 target.
2. Open the `uart_aes_TX` project in an ESP-IDF-compatible environment.
3. Configure the target and build the transmitter firmware.
4. Flash the firmware to the transmitter ESP32.
5. Repeat the process for the `uart_aes_RX` project and receiver ESP32.
6. Connect the hardware according to the circuit diagram.
7. Run both nodes and observe the key-exchange and encrypted-telemetry process using the available serial output.

Use the exact ESP32 target, UART settings, and pin assignments specified by the project configuration and source code.

## Project Documentation

The repository includes the following diagrams:

- **Circuit diagram:** Hardware interconnections.
- **Flow chart:** Overall program flow.
- **State machine:** Communication and firmware states.

## Security Notes

- ECDH is used to establish a shared secret; AES-128 is used for symmetric encryption.
- A production deployment should authenticate the ECDH exchange to protect against man-in-the-middle attacks.
- Use an appropriate key-derivation function (KDF) with context separation when deriving session keys.
- Use an authenticated-encryption mode or a separate message-authentication mechanism to detect tampering. Encryption alone does not guarantee message integrity.
- Nonces or initialization vectors must be generated and managed according to the selected AES mode and must not be reused where the mode prohibits reuse.
- Do not commit private keys, credentials, or other secrets to the repository.

## Project Status

This repository contains the transmitter and receiver firmware, project configuration files, and system diagrams. Refer to the source code and the individual firmware READMEs for implementation-specific details.

## License

No license has been specified. Unless a license is added, the repository should be treated as **all rights reserved**.
