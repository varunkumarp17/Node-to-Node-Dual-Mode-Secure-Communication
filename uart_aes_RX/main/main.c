///////////////////////////////////////////////////////////////////////////////////////////////////
// MACROS /////////////////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
#include <stdio.h>
#include <string.h>
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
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

#define Tx 17      // UART2 TX pin of this board (unused, link is one-way)
#define Rx 16      // UART2 RX pin of this board  <-  Node A GPIO17
#define UART_PORT UART_NUM_2

/* mbedtls_ecdh_make_public() writes the TLS point format: [len=65][04 X Y] = 66 bytes (not 65) */
#define PUBKEY_LEN 66

/* Same UUIDs as the Arduino file (NimBLE wants the bytes reversed) */
static const ble_uuid128_t SERVICE_UUID = BLE_UUID128_INIT(
    0xdf, 0x84, 0xd6, 0xe8, 0xc1, 0x1a, 0xd2, 0xbf, 0x82, 0x44, 0x94, 0x41, 0x2d, 0xa7, 0x87, 0xa7);
static const ble_uuid128_t MY_PUBLIC_KEY_UUID = BLE_UUID128_INIT(      // Node A's key: we READ it
    0xe2, 0xe1, 0xc4, 0x58, 0xb8, 0xbb, 0x9b, 0xbe, 0x72, 0x4d, 0xdd, 0x9d, 0xe6, 0x50, 0xf1, 0x97);
static const ble_uuid128_t PEER_PUBLIC_KEY_UUID = BLE_UUID128_INIT(    // we WRITE our key here
    0xcd, 0x94, 0x1e, 0xbe, 0xf9, 0xaa, 0x49, 0x9b, 0xeb, 0x4c, 0x7e, 0xb9, 0xbc, 0xaf, 0x15, 0x95);

/* connectToServer() waits for these (NimBLE is callback based, Arduino BLE was blocking) */
#define EV_CONNECTED   (1 << 0)
#define EV_SVC_DONE    (1 << 1)
#define EV_CHR_DONE    (1 << 2)
#define EV_READ_DONE   (1 << 3)
#define EV_WRITE_DONE  (1 << 4)
#define EV_FAIL        (1 << 5)
#define EV_ALL         0xFF
///////////////////////////////////////////////////////////////////////////////////////////////////


///////////////////////////////////////////////////////////////////////////////////////////////////
// GLOBALS ////////////////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
struct dht22Readings
{
  float tempe;
  float humid;
};

TaskHandle_t receiveAndStore_handle;
TaskHandle_t keySetup_handle;

mbedtls_entropy_context entropy_ctx;
mbedtls_ctr_drbg_context drbg_ctx;
mbedtls_ecdh_context ecdh_ctx;
mbedtls_aes_context aes_ctx;

uint8_t decKey[16] = {0};

static volatile bool doConnect = false;
static volatile bool connected = false;
static volatile bool exchangeDone = false;
static volatile bool needScan = false;
static volatile bool stackSynced = false;
static ble_addr_t myDeviceAddr;
static uint8_t own_addr_type;
static uint16_t conn_handle = BLE_HS_CONN_HANDLE_NONE;

static EventGroupHandle_t bleEvents;
static uint16_t svc_start, svc_end, h_nodeA_pub, h_my_pub_write;
static bool svc_found;
static uint16_t rd_len;
static uint8_t nodeA_pub[PUBKEY_LEN];

static int gap_event_cb(struct ble_gap_event *event, void *arg);

/* ---------------- GATT client callbacks (each one just records the result and sets an event bit) ---------------- */
static int write_cb(uint16_t conn, const struct ble_gatt_error *err, struct ble_gatt_attr *attr, void *arg)
{
  if (err->status == 0 || err->status == BLE_HS_EDONE)
    xEventGroupSetBits(bleEvents, EV_WRITE_DONE);
  else
    xEventGroupSetBits(bleEvents, EV_FAIL);
  return 0;
}

static int read_cb(uint16_t conn, const struct ble_gatt_error *err, struct ble_gatt_attr *attr, void *arg)
{
  if (err->status == 0 && attr != NULL && attr->om != NULL)
  {
    uint16_t n = OS_MBUF_PKTLEN(attr->om);
    if (rd_len + n > PUBKEY_LEN) { xEventGroupSetBits(bleEvents, EV_FAIL); return 0; }
    os_mbuf_copydata(attr->om, 0, n, nodeA_pub + rd_len);     // long reads arrive in chunks
    rd_len += n;
    if (rd_len == PUBKEY_LEN) xEventGroupSetBits(bleEvents, EV_READ_DONE);
    return 0;
  }
  if (err->status == BLE_HS_EDONE)
  {
    xEventGroupSetBits(bleEvents, rd_len == PUBKEY_LEN ? EV_READ_DONE : EV_FAIL);
    return 0;
  }
  xEventGroupSetBits(bleEvents, EV_FAIL);
  return 0;
}

static int disc_chr_cb(uint16_t conn, const struct ble_gatt_error *err, const struct ble_gatt_chr *chr, void *arg)
{
  if (err->status == 0 && chr != NULL)
  {
    if (ble_uuid_cmp(&chr->uuid.u, &MY_PUBLIC_KEY_UUID.u) == 0)        h_nodeA_pub = chr->val_handle;
    else if (ble_uuid_cmp(&chr->uuid.u, &PEER_PUBLIC_KEY_UUID.u) == 0) h_my_pub_write = chr->val_handle;
    return 0;
  }
  xEventGroupSetBits(bleEvents, err->status == BLE_HS_EDONE ? EV_CHR_DONE : EV_FAIL);
  return 0;
}

static int disc_svc_cb(uint16_t conn, const struct ble_gatt_error *err, const struct ble_gatt_svc *svc, void *arg)
{
  if (err->status == 0 && svc != NULL)
  {
    svc_start = svc->start_handle;
    svc_end = svc->end_handle;
    svc_found = true;
    return 0;
  }
  xEventGroupSetBits(bleEvents, err->status == BLE_HS_EDONE ? EV_SVC_DONE : EV_FAIL);
  return 0;
}

/* ---------------- GAP: equivalent of MyClientCallback + MyAdvertisedDeviceCallbacks ---------------- */
static void start_scan(void)
{
  struct ble_gap_disc_params dp;
  memset(&dp, 0, sizeof(dp));
  dp.passive = 1;                    // service UUID is in the main advertisement packet
  dp.filter_duplicates = 1;
  int rc = ble_gap_disc(own_addr_type, BLE_HS_FOREVER, &dp, gap_event_cb, NULL);   // scans until Node A is found
  if (rc != 0 && rc != BLE_HS_EALREADY)
  {
    printf("[BLE] scan start failed rc=%d, will retry\n", rc);
    needScan = true;
  }
}

static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
  switch (event->type)
  {
    case BLE_GAP_EVENT_DISC:           // MyAdvertisedDeviceCallbacks::onResult
    {
      struct ble_hs_adv_fields f;
      if (doConnect || ble_hs_adv_parse_fields(&f, event->disc.data, event->disc.length_data) != 0) return 0;
      bool match = false;
      for (int i = 0; i < f.num_uuids128; i++)
        if (ble_uuid_cmp(&f.uuids128[i].u, &SERVICE_UUID.u) == 0) match = true;
      if (!match) return 0;

      ble_gap_disc_cancel();                 // BLEDevice::getScan()->stop()
      myDeviceAddr = event->disc.addr;
      doConnect = true;
      printf("[BLE] Found Node A! Initiating connection...\n");
      return 0;
    }

    case BLE_GAP_EVENT_CONNECT:        // MyClientCallback::onConnect
      if (event->connect.status == 0)
      {
        conn_handle = event->connect.conn_handle;
        connected = true;
        printf("[BLE] Connected to Node A\n");
        xEventGroupSetBits(bleEvents, EV_CONNECTED);
      }
      else
      {
        xEventGroupSetBits(bleEvents, EV_FAIL);
      }
      return 0;

    case BLE_GAP_EVENT_DISCONNECT:     // MyClientCallback::onDisconnect
      connected = false;
      exchangeDone = false;              // key is void after a disconnect -> redo the exchange
      conn_handle = BLE_HS_CONN_HANDLE_NONE;
      printf("[BLE] Disconnected from Node A\n");
      xEventGroupSetBits(bleEvents, EV_FAIL);
      needScan = true;
      return 0;

    default:
      return 0;
  }
}

static void on_sync(void)
{
  int rc = ble_hs_util_ensure_addr(0);
  if (rc == 0) rc = ble_hs_id_infer_auto(0, &own_addr_type);
  if (rc != 0) { printf("[BLE] address setup failed rc=%d\n", rc); return; }
  stackSynced = true;
  needScan = true;
}

static void host_task(void *param)
{
  nimble_port_run();
  nimble_port_freertos_deinit();
}

static bool waitFor(EventBits_t bit, int timeout_ms)
{
  EventBits_t b = xEventGroupWaitBits(bleEvents, bit | EV_FAIL, pdFALSE, pdFALSE, pdMS_TO_TICKS(timeout_ms));
  return (b & bit) && !(b & EV_FAIL);
}

static void dropLink(void)
{
  if (conn_handle != BLE_HS_CONN_HANDLE_NONE)
    ble_gap_terminate(conn_handle, BLE_ERR_REM_USER_CONN_TERM);
  needScan = true;
}
///////////////////////////////////////////////////////////////////////////////////////////////////


///////////////////////////////////////////////////////////////////////////////////////////////////
// FUNCTION PROTOTYPES ////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
void UARTreceiveAndStore_func(void *pvParameters);
void BLEkeySetup_func(void *pvParameters);
bool connectToServer(void);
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

  bleEvents = xEventGroupCreate();

  mbedtls_entropy_init(&entropy_ctx);
  mbedtls_ctr_drbg_init(&drbg_ctx);
  mbedtls_ecdh_init(&ecdh_ctx);
  mbedtls_aes_init(&aes_ctx);

  // Serial2.begin(115200, SERIAL_8N1, Tx, Rx)  -> RX = GPIO16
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

  int status = 1;
  do
  {
    status = mbedtls_ctr_drbg_seed(&drbg_ctx, mbedtls_entropy_func, &entropy_ctx, NULL, 0);
    printf("DRNG Seeding status: %d\n", status);
  } while(status != 0);

  xTaskCreatePinnedToCore(UARTreceiveAndStore_func, "UART_TASK", 8192, NULL, 1, &receiveAndStore_handle, 1);
  xTaskCreatePinnedToCore(BLEkeySetup_func, "BLE_TASK", 8192, NULL, 1, &keySetup_handle, 0);   // 8192: ECDH needs more than 4096
}
///////////////////////////////////////////////////////////////////////////////////////////////////


///////////////////////////////////////////////////////////////////////////////////////////////////
// FUNCTION DEFINITIONS ///////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////////////////////////
void UARTreceiveAndStore_func(void *pvParameters)
{
  while(1)
  {
    printf("UART Task in progress.....\n");

    //AES-128 Encrypted payload obtained through UART
    uint8_t RxBuff_x[16] = {0};
    uint8_t iv_Rx[16] = {0};

    // FIX: uart_read_bytes() waits until 16 bytes arrived (Serial2.read() returned whatever was there).
    // On a short read we flush, so a partial frame can't leave us misaligned forever.
    int received = uart_read_bytes(UART_PORT, RxBuff_x, sizeof(RxBuff_x), pdMS_TO_TICKS(3000));
    if(received < 16)
    {
      printf("! UART Read Error !\n");
      uart_flush_input(UART_PORT);
      continue;
    }
    printf("Received %d bytes through UART\n", received);

    printf("Encrypted Data from Rx:  ");
    for(int i=0; i<16; i++)
    {
      printf("%02x ", RxBuff_x[i]);
    }
    printf("\n");

    // NEW: do not decrypt with the all-zero key before the exchange has finished
    if(!exchangeDone)
    {
      printf("! ECDH key not ready yet, frame ignored !\n");
      continue;
    }

    //AES-128 Decryption
    int status = mbedtls_aes_setkey_dec(&aes_ctx, decKey, sizeof(decKey)*8);
    if(status != 0)
    {
      printf("! Dec Key Setup Failed !\n");
      continue;
    }

    uint8_t RxBuff[16] = {0};
    status = mbedtls_aes_crypt_cbc(&aes_ctx, MBEDTLS_AES_DECRYPT, sizeof(RxBuff_x), iv_Rx, RxBuff_x, RxBuff);
    if(status != 0)
    {
      printf("! Decryption Failed !\n");
      continue;
    }

    printf("Decrypted Data:  ");
    for(int i=0; i<16; i++)
      printf("%02x ", RxBuff[i]);
    printf("\n");

    struct dht22Readings dhtVar;
    memcpy(&dhtVar, RxBuff, sizeof(dhtVar));
    printf("Temperature = %.1f C   Humidity = %.1f %%\n", dhtVar.tempe, dhtVar.humid);

    printf("UART Task Restart\n");
  }
}


bool connectToServer(void)
{
  xEventGroupClearBits(bleEvents, EV_ALL);
  svc_found = false;
  svc_start = svc_end = h_nodeA_pub = h_my_pub_write = 0;
  rd_len = 0;

  printf("[BLE] Connecting to Node A...\n");

  int rc = ble_gap_connect(own_addr_type, &myDeviceAddr, 30000, NULL, gap_event_cb, NULL);
  if (rc != 0 || !waitFor(EV_CONNECTED, 32000))
  {
    printf("[BLE] Failed to connect.\n");
    needScan = true;
    return false;
  }
  printf("[BLE] Connected successfully.\n");

  // BLERemoteService* pRemoteService = pClient->getService(SERVICE_UUID);
  rc = ble_gattc_disc_svc_by_uuid(conn_handle, &SERVICE_UUID.u, disc_svc_cb, NULL);
  if (rc != 0 || !waitFor(EV_SVC_DONE, 10000) || !svc_found)
  {
    printf("[BLE] Failed to find service UUID\n");
    dropLink();
    return false;
  }

  // pRemoteService->getCharacteristic(...)  x2
  rc = ble_gattc_disc_all_chrs(conn_handle, svc_start, svc_end, disc_chr_cb, NULL);
  if (rc != 0 || !waitFor(EV_CHR_DONE, 10000) || h_nodeA_pub == 0 || h_my_pub_write == 0)
  {
    printf("[BLE] Failed to find public key characteristics\n");
    dropLink();
    return false;
  }

  // fresh context for every attempt (the original leaked it on retry)
  mbedtls_ecdh_free(&ecdh_ctx);
  mbedtls_ecdh_init(&ecdh_ctx);

  int status = mbedtls_ecdh_setup(&ecdh_ctx, MBEDTLS_ECP_DP_SECP256R1);
  if(status != 0)
  {
    printf("! ECDH Setup Failed !\n");
    dropLink();
    return false;
  }

  uint8_t local_pub_key[PUBKEY_LEN] = {0};
  size_t olen = 0;
  status = mbedtls_ecdh_make_public(&ecdh_ctx, &olen, local_pub_key, sizeof(local_pub_key), mbedtls_ctr_drbg_random, &drbg_ctx);
  if(status != 0 || olen != PUBKEY_LEN)
  {
    printf("! ECDH Keypair Generation Failed !\n");
    dropLink();
    return false;
  }

  // String nodeA_pub_str = pRemoteMyPubChar->readValue();
  rc = ble_gattc_read_long(conn_handle, h_nodeA_pub, 0, read_cb, NULL);
  if (rc != 0 || !waitFor(EV_READ_DONE, 10000) || rd_len != PUBKEY_LEN)
  {
    printf("[BLE] Invalid public key length received from Node A\n");
    dropLink();
    return false;
  }

  // pRemotePeerPubChar->writeValue(local_pub_key, olen);
  // FIX: written WITH response and as a long write (66 bytes > default MTU payload); Arduino's
  //      writeValue() defaulted to "no response", which truncates to ~20 bytes.
  rc = -1;
  for (int i = 0; i < 10 && rc != 0; i++)
  {
    struct os_mbuf *om = ble_hs_mbuf_from_flat(local_pub_key, PUBKEY_LEN);
    if (om != NULL)
      rc = ble_gattc_write_long(conn_handle, h_my_pub_write, 0, om, write_cb, NULL);
    if (rc != 0) vTaskDelay(pdMS_TO_TICKS(100));    // the long read may still be finishing
  }
  if (rc != 0 || !waitFor(EV_WRITE_DONE, 10000))
  {
    printf("[BLE] Failed to send Node B public key to Node A.\n");
    dropLink();
    return false;
  }
  printf("[BLE] Sent Node B public key to Node A.\n");

  status = mbedtls_ecdh_read_public(&ecdh_ctx, nodeA_pub, PUBKEY_LEN);
  if (status != 0)
  {
    printf("[BLE] Failed to read Node A public key!\n");
    dropLink();
    return false;
  }

  uint8_t secret[32];
  size_t secret_len = 0;
  status = mbedtls_ecdh_calc_secret(&ecdh_ctx, &secret_len, secret, sizeof(secret), mbedtls_ctr_drbg_random, &drbg_ctx);
  if (status == 0)
  {
    memcpy(decKey, secret, 16);
    exchangeDone = true;
    printf("[BLE] ECDH Key Exchange Complete! decKey derived successfully.\n");
  }
  else
  {
    printf("[BLE] Failed to compute ECDH secret.\n");
    dropLink();
    return false;
  }

  return true;
}


void BLEkeySetup_func(void *pvParameters)
{
  printf("[BLE] Initializing BLE Client Scanner...\n");

  // BLEDevice::init("ESP32_Secure_Node_B");
  ESP_ERROR_CHECK(nimble_port_init());
  ble_hs_cfg.sync_cb = on_sync;                      // on_sync() requests the first scan
  ble_svc_gap_init();
  ble_svc_gatt_init();
  ble_svc_gap_device_name_set("ESP32_Secure_Node_B");
  nimble_port_freertos_init(host_task);

  while(1)
  {
    if (needScan && stackSynced && !doConnect && !connected)
    {
      needScan = false;
      vTaskDelay(pdMS_TO_TICKS(1000));               // no tight reconnect loop
      start_scan();                                  // FIX: scan keeps going until Node A is found / re-found
    }

    if (doConnect)
    {
      if (connectToServer())
      {
        printf("[BLE] Connected and key exchange finished.\n");
      }
      else
      {
        printf("[BLE] Connection failed, restarting scan...\n");
      }
      doConnect = false;
    }

    if (exchangeDone)
    {
      vTaskDelay(pdMS_TO_TICKS(1000));
      continue;
    }

    vTaskDelay(pdMS_TO_TICKS(500));
  }
}
///////////////////////////////////////////////////////////////////////////////////////////////////
