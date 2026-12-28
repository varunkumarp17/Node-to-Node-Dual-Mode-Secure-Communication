///////////////////////////////////////////////////////////////////////////////////////////////////
// MACROS /////////////////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
#include <stdio.h>
#include <string.h>
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/uart.h"
#include "nvs_flash.h"

#include "mbedtls/ecdh.h"
#include "mbedtls/aes.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#include "dht22.h"

#define DHTPIN   GPIO_NUM_12
#define Tx       17
#define Rx       16
#define UART_PORT UART_NUM_2

/* mbedtls_ecdh_make_public() writes the TLS point format: [len=65][04 X Y] = 66 bytes (not 65) */
#define PUBKEY_LEN 66

/* Same UUIDs as the Arduino file (NimBLE wants the bytes reversed)
 *   SERVICE_UUID         a787a72d-4194-4482-bfd2-1ac1e8d684df
 *   MY_PUBLIC_KEY_UUID   97f150e6-9ddd-4d72-be9b-bbb858c4e1e2   (Node B reads our key here)
 *   PEER_PUBLIC_KEY_UUID 9515afbc-b97e-4ceb-9b49-aaf9be1e94cd   (Node B writes its key here)  */
static const ble_uuid128_t SERVICE_UUID = BLE_UUID128_INIT(
    0xdf, 0x84, 0xd6, 0xe8, 0xc1, 0x1a, 0xd2, 0xbf, 0x82, 0x44, 0x94, 0x41, 0x2d, 0xa7, 0x87, 0xa7);
static const ble_uuid128_t MY_PUBLIC_KEY_UUID = BLE_UUID128_INIT(
    0xe2, 0xe1, 0xc4, 0x58, 0xb8, 0xbb, 0x9b, 0xbe, 0x72, 0x4d, 0xdd, 0x9d, 0xe6, 0x50, 0xf1, 0x97);
static const ble_uuid128_t PEER_PUBLIC_KEY_UUID = BLE_UUID128_INIT(
    0xcd, 0x94, 0x1e, 0xbe, 0xf9, 0xaa, 0x49, 0x9b, 0xeb, 0x4c, 0x7e, 0xb9, 0xbc, 0xaf, 0x15, 0x95);
///////////////////////////////////////////////////////////////////////////////////////////////////


///////////////////////////////////////////////////////////////////////////////////////////////////
// GLOBALS ////////////////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
struct dht22Readings
{
  float tempe;
  float humid;
};

TaskHandle_t readAndSend_handle;
TaskHandle_t keySetup_handle;

mbedtls_entropy_context entropy_ctx;
mbedtls_ctr_drbg_context drbg_ctx;
mbedtls_ecdh_context ecdh_ctx;
mbedtls_aes_context aes_ctx;

uint8_t enc_key[16] = {0};

static volatile bool ecdh_complete = false;
static volatile bool peer_key_received = false;   // set by the BLE write callback, handled in BLE task

static uint8_t my_public_key[PUBKEY_LEN] = {0};
static uint8_t peer_public_key[PUBKEY_LEN] = {0};
static uint8_t own_addr_type;

static int gap_event_cb(struct ble_gap_event *event, void *arg);

/* ---- GATT: equivalent of NodeAPeerKeyCallbacks::onWrite + the readable public-key characteristic ---- */
static int gatt_access_cb(uint16_t conn_handle, uint16_t attr_handle,
                          struct ble_gatt_access_ctxt *ctxt, void *arg)
{
  if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR &&
      ble_uuid_cmp(ctxt->chr->uuid, &MY_PUBLIC_KEY_UUID.u) == 0)
  {
    return os_mbuf_append(ctxt->om, my_public_key, PUBKEY_LEN) == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
  }

  if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR &&
      ble_uuid_cmp(ctxt->chr->uuid, &PEER_PUBLIC_KEY_UUID.u) == 0)
  {
    if (OS_MBUF_PKTLEN(ctxt->om) != PUBKEY_LEN)
    {
      printf("[BLE] Node A: peer public key has wrong length!\n");
      return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    uint16_t copied = 0;
    if (ble_hs_mbuf_to_flat(ctxt->om, peer_public_key, PUBKEY_LEN, &copied) != 0 || copied != PUBKEY_LEN)
      return BLE_ATT_ERR_UNLIKELY;

    peer_key_received = true;     // heavy ECDH math is done in BLEkeySetup_func, not in this callback
    return 0;
  }
  return BLE_ATT_ERR_UNLIKELY;
}

static const struct ble_gatt_svc_def gatt_svcs[] = {
  {
    .type = BLE_GATT_SVC_TYPE_PRIMARY,
    .uuid = &SERVICE_UUID.u,
    .characteristics = (struct ble_gatt_chr_def[]) {
      { .uuid = &MY_PUBLIC_KEY_UUID.u,   .access_cb = gatt_access_cb, .flags = BLE_GATT_CHR_F_READ  },
      { .uuid = &PEER_PUBLIC_KEY_UUID.u, .access_cb = gatt_access_cb, .flags = BLE_GATT_CHR_F_WRITE },
      { 0 }
    },
  },
  { 0 }
};

static void start_advertising(void)
{
  struct ble_hs_adv_fields fields;
  memset(&fields, 0, sizeof(fields));
  fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
  fields.uuids128 = &SERVICE_UUID;
  fields.num_uuids128 = 1;
  fields.uuids128_is_complete = 1;
  ble_gap_adv_set_fields(&fields);

  struct ble_hs_adv_fields rsp;
  memset(&rsp, 0, sizeof(rsp));
  const char *name = ble_svc_gap_device_name();
  rsp.name = (uint8_t *)name;
  rsp.name_len = strlen(name);
  rsp.name_is_complete = 1;
  ble_gap_adv_rsp_set_fields(&rsp);

  struct ble_gap_adv_params params;
  memset(&params, 0, sizeof(params));
  params.conn_mode = BLE_GAP_CONN_MODE_UND;
  params.disc_mode = BLE_GAP_DISC_MODE_GEN;
  int rc = ble_gap_adv_start(own_addr_type, NULL, BLE_HS_FOREVER, &params, gap_event_cb, NULL);
  if (rc == 0)
    printf("[BLE] Node A: Advertising started, waiting for Node B connection...\n");
  else if (rc != BLE_HS_EALREADY)
    printf("[BLE] Node A: advertising failed, rc=%d\n", rc);
}

static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
  switch (event->type)
  {
    case BLE_GAP_EVENT_CONNECT:
      printf("[BLE] Node A: connect event, status=%d\n", event->connect.status);
      if (event->connect.status != 0)
        start_advertising();
      break;

    case BLE_GAP_EVENT_DISCONNECT:
      printf("[BLE] Node A: Node B disconnected, key discarded, advertising again\n");
      ecdh_complete = false;           // stop sending with a key the peer may no longer have
      start_advertising();
      break;

    default:
      break;
  }
  return 0;
}

static void on_sync(void)
{
  int rc = ble_hs_util_ensure_addr(0);
  if (rc == 0) rc = ble_hs_id_infer_auto(0, &own_addr_type);
  if (rc != 0) { printf("[BLE] address setup failed rc=%d\n", rc); return; }
  start_advertising();
}

static void host_task(void *param)
{
  nimble_port_run();
  nimble_port_freertos_deinit();
}
///////////////////////////////////////////////////////////////////////////////////////////////////


///////////////////////////////////////////////////////////////////////////////////////////////////
// FUNCTION PROTOTYPES ////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
void UARTreadAndSend_func(void *pvParameters);
void BLEkeySetup_func(void *pvParameters);
///////////////////////////////////////////////////////////////////////////////////////////////////


///////////////////////////////////////////////////////////////////////////////////////////////////
// MAIN FUNCTION //////////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
void app_main(void)
{
  esp_err_t err = nvs_flash_init();                  // needed by the BLE controller
  if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND)
  {
    ESP_ERROR_CHECK(nvs_flash_erase());
    err = nvs_flash_init();
  }
  ESP_ERROR_CHECK(err);

  mbedtls_entropy_init(&entropy_ctx);
  mbedtls_ctr_drbg_init(&drbg_ctx);
  mbedtls_ecdh_init(&ecdh_ctx);
  mbedtls_aes_init(&aes_ctx);

  // Serial2.begin(115200, SERIAL_8N1, Rx, Tx)
  const uart_config_t uart_cfg = {
    .baud_rate = 115200,
    .data_bits = UART_DATA_8_BITS,
    .parity = UART_PARITY_DISABLE,
    .stop_bits = UART_STOP_BITS_1,
    .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
    .source_clk = UART_SCLK_DEFAULT,
  };
  ESP_ERROR_CHECK(uart_driver_install(UART_PORT, 512, 0, 0, NULL, 0));
  ESP_ERROR_CHECK(uart_param_config(UART_PORT, &uart_cfg));
  ESP_ERROR_CHECK(uart_set_pin(UART_PORT, Tx, Rx, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));

  dht22_init(DHTPIN);                                // dht22.begin()

  int status = 1;
  do
  {
    status = mbedtls_ctr_drbg_seed(&drbg_ctx, mbedtls_entropy_func, &entropy_ctx, NULL, 0);
    printf("DRNG Seeding status: %d\n", status);
  } while(status != 0);

  xTaskCreatePinnedToCore(UARTreadAndSend_func, "UART_TASK", 8192, NULL, 1, &readAndSend_handle, 1);
  xTaskCreatePinnedToCore(BLEkeySetup_func, "BLE_TASK", 8192, NULL, 1, &keySetup_handle, 0);  // 8192: ECDH needs more than 4096
}
///////////////////////////////////////////////////////////////////////////////////////////////////


///////////////////////////////////////////////////////////////////////////////////////////////////
// FUNCTION DEFINITIONS ///////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
void UARTreadAndSend_func(void *pvParameters)
{
  while(1)
  {
    printf("\nUART Task in progress.....\n");

    struct dht22Readings dhtVar;   //Memory to store sensor values

    //Reading from Sensor
    if (dht22_read(DHTPIN, &dhtVar.tempe, &dhtVar.humid) != ESP_OK)
    {
      printf("! Invalid DHT22 readings !\n");
      vTaskDelay(pdMS_TO_TICKS(2000));
      continue;
    }

    //Unencrypted Payload - Packed sensor reading
    uint8_t TxBuff[16] = {0};
    memcpy(TxBuff, &dhtVar, sizeof(dhtVar));
    printf("DHT Data:  ");
    for(int i=0; i<16; i++)
      printf("%02x ", TxBuff[i]);
    printf("\n");

    // NEW: do not send anything until the ECDH key exists (original encrypted with an all-zero key)
    if (!ecdh_complete)
    {
      printf("! ECDH key not ready yet, nothing sent !\n");
      vTaskDelay(pdMS_TO_TICKS(2000));
      continue;
    }

    //AES-128 Encryption
    int status = mbedtls_aes_setkey_enc(&aes_ctx, enc_key, sizeof(enc_key)*8);
    if(status != 0)
    {
      printf("! Enc Key Setup Failed !\n");
      vTaskDelay(pdMS_TO_TICKS(2000));
      continue;
    }

    uint8_t TxBuff_x[16] = {0};
    uint8_t iv_Tx[16] = {0};
    status = mbedtls_aes_crypt_cbc(&aes_ctx, MBEDTLS_AES_ENCRYPT, sizeof(TxBuff), iv_Tx, TxBuff, TxBuff_x);
    if(status != 0)
    {
      printf("! Encryption Failed !\n");
      vTaskDelay(pdMS_TO_TICKS(2000));
      continue;
    }

    printf("Encrypted Data from Tx:  ");
    for(int i=0; i<16; i++)
      printf("%02x ", TxBuff_x[i]);
    printf("\n");

    //Transmitting Ciphertext through UART
    int sent = uart_write_bytes(UART_PORT, TxBuff_x, sizeof(TxBuff_x));
    uart_wait_tx_done(UART_PORT, pdMS_TO_TICKS(100));
    printf("Sent %d bytes through UART", sent);

    vTaskDelay(pdMS_TO_TICKS(2000));
    printf("\nUART Task Restart\n");
  }
}


void BLEkeySetup_func(void *pvParameters)
{
  int status = mbedtls_ecdh_setup(&ecdh_ctx, MBEDTLS_ECP_DP_SECP256R1);
  if(status != 0)
  {
    printf("! ECDH Setup Failed !\n");
  }

  size_t olen = 0;

  // FIX: buffer is 66 bytes - mbedtls adds a 1-byte length prefix in front of the 65-byte point
  status = mbedtls_ecdh_make_public(&ecdh_ctx, &olen, my_public_key, sizeof(my_public_key), mbedtls_ctr_drbg_random, &drbg_ctx);
  if(status != 0 || olen != PUBKEY_LEN)
  {
    printf("! ECDH Keypair Generation Failed !\n");
  }

  // BLEDevice::init / createServer / createService / createCharacteristic ... (NimBLE equivalent)
  ESP_ERROR_CHECK(nimble_port_init());
  ble_hs_cfg.sync_cb = on_sync;                      // starts advertising once the stack is ready
  ble_svc_gap_init();
  ble_svc_gatt_init();
  ble_gatts_count_cfg(gatt_svcs);
  ble_gatts_add_svcs(gatt_svcs);
  ble_svc_gap_device_name_set("ESP32_Secure_Node_A");
  nimble_port_freertos_init(host_task);

  while(1)
  {
    if(peer_key_received)
    {
      peer_key_received = false;

      // Node B's public key arrived over BLE -> compute the shared secret (was done inside onWrite)
      status = mbedtls_ecdh_read_public(&ecdh_ctx, peer_public_key, PUBKEY_LEN);
      if(status != 0)
      {
        printf("[BLE] Node A: Failed to read peer public key!\n");
      }
      else
      {
        uint8_t secret[32];
        size_t slen = 0;
        status = mbedtls_ecdh_calc_secret(&ecdh_ctx, &slen, secret, sizeof(secret), mbedtls_ctr_drbg_random, &drbg_ctx);
        if(status == 0)
        {
          memcpy(enc_key, secret, 16);
          ecdh_complete = true;
          printf("[BLE] Node A: ECDH Secret calculated successfully! Encryption key derived.\n");
        }
        else
        {
          printf("[BLE] Node A: ECDH Secret calculation failed!\n");
        }
      }
    }

    if(ecdh_complete)
    {
      vTaskDelay(pdMS_TO_TICKS(1000));   // polled faster than the original so a new key is picked up quickly
      continue;
    }

    vTaskDelay(pdMS_TO_TICKS(500));
  }
}
///////////////////////////////////////////////////////////////////////////////////////////////////
