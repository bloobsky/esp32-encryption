/*
  CTR   : [flag=1][IV 16 B][ciphertext]
  GCM   : [flag=2][nonce 12 B][ciphertext][tag 16 B]
  ChaCha: [flag=3][nonce 12 B][ciphertext][tag 16 B]
  ASCON : [flag=4][nonce 16 B][ciphertext][tag 16 B]
*/

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <Crypto.h>
#include <AES.h>
#include <CTR.h>
#include <mbedtls/gcm.h>
#include "chacha20poly1305.h"
#include "ascon128a.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "secrets.h"


/* MQTT client and Wi-Fi client instances */
WiFiClientSecure wifi_client;
PubSubClient     mqtt(wifi_client);
static uint8_t mqttPayload[2500]; // max payload size

/* Testing parameters*/
#define TOTAL_MESSAGES     1500   // messages per static algorithm run  
#define ADAPTIVE_MESSAGES  1500   // messages for the adaptive policy run 
#define MIN_PAYLOAD         256   // smallest payload in bytes
#define MAX_PAYLOAD        2048   // largest payload in bytes

static const int GCM_NONCE_LEN   = 12;
static const int GCM_TAG_LEN     = 16;
static const int CHA_NONCE_LEN   = 12;
static const int CHA_TAG_LEN     = 16;
static const int ASCON_NONCE_LEN = 16;
static const int ASCON_TAG_LEN   = 16;

// Algorithms names
static const char *ALGO_NAME[5] = {
    "ADAPTIVE", "CTR", "GCM", "CHACHA20", "ASCON128"
};

// Encryption (CTR and ASCON has no wrapper as it is called directly)
// GCM
static bool gcm_encrypt(
    const uint8_t *key,   size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *pt,    size_t pt_len,
    uint8_t *ct, uint8_t *tag, size_t tag_len)
{
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES,
                                 key, (unsigned)(key_len * 8));
    if (rc == 0)
        rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT,
                                        pt_len, nonce, nonce_len,
                                        nullptr, 0, pt, ct, tag_len, tag);
    mbedtls_gcm_free(&ctx);
    return rc == 0;
}
// ChaCha20
static void chacha_encrypt(
    const uint8_t nonce[12],
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct, uint8_t tag[16])
{
    chacha20poly1305_encrypt(CHACHA_KEY_256, nonce, pt, pt_len, ct, tag);
}

// Payload generator 
// For saving heap memory the length is controller by caller
// w/o reserve() it would relocate multiple times during generation,
// which would use a lot of heap 
// Optimisation in place 
static String buildPayload(uint32_t msg_id, int target_len) {
    String s;
    s.reserve(target_len);
    s += "MSG:";
    s += String(msg_id);
    s += ";TS:";
    s += String(millis());
    s += ";";
    while ((int)s.length() < target_len) {
        char c = (char)random(32, 126);
        if (c == '\n' || c == '\r') c = '_';
        s += c;
    }
    return s;
}

// Encrypt & Publish
static bool encryptAndPublish(
    uint32_t      msg_id,
    int           algo,       // which algorithm to use 
    const String &plainText,
    int           run_mode)   // 0 adaptive, 1-4 use for static
{
    int len = plainText.length();
    int payload_len   = 0;
    unsigned long enc_time_us = 0;

    uint32_t heap_before = ESP.getFreeHeap();

    // CTR
    if (algo == 1) {
        byte iv[16];
        for (int i = 0; i < 16; i++) iv[i] = (byte)random(0, 256);
        mqttPayload[0] = 1;
        memcpy(mqttPayload + 1, iv, 16);

        CTR<AES128> ctr;
        ctr.clear();
        ctr.setKey((byte*)AES_KEY_128, sizeof(AES_KEY_128));
        ctr.setIV(iv, sizeof(iv));

        unsigned long t0 = micros();
        ctr.encrypt(mqttPayload + 17, (const byte*)plainText.c_str(), len);
        enc_time_us = micros() - t0;
        payload_len = 1 + 16 + len;

    // AES-GCM
    } else if (algo == 2) {
        uint8_t nonce[GCM_NONCE_LEN];
        for (int i = 0; i < GCM_NONCE_LEN; i++) nonce[i] = (uint8_t)random(0, 256);
        mqttPayload[0] = 2;
        memcpy(mqttPayload + 1, nonce, GCM_NONCE_LEN);

        uint8_t *ct_ptr = mqttPayload + 1 + GCM_NONCE_LEN;
        uint8_t  tag[GCM_TAG_LEN];

        unsigned long t0 = micros();
        bool ok = gcm_encrypt(AES_KEY_128, sizeof(AES_KEY_128),
                               nonce, sizeof(nonce),
                               (const uint8_t*)plainText.c_str(), len,
                               ct_ptr, tag, sizeof(tag));
        enc_time_us = micros() - t0;

        if (!ok) { Serial.println("GCM encryptoin failed"); 
          return false; 
        }

        memcpy(ct_ptr + len, tag, GCM_TAG_LEN);
        payload_len = 1 + GCM_NONCE_LEN + len + GCM_TAG_LEN;

    // ChaCha20-Poly1305
    } else if (algo == 3) {
        uint8_t nonce[CHA_NONCE_LEN];
        for (int i = 0; i < CHA_NONCE_LEN; i++) nonce[i] = (uint8_t)random(0, 256);
        mqttPayload[0] = 3;
        memcpy(mqttPayload + 1, nonce, CHA_NONCE_LEN);

        uint8_t *ct_ptr = mqttPayload + 1 + CHA_NONCE_LEN;
        uint8_t  tag[CHA_TAG_LEN];

        unsigned long t0 = micros();
        chacha_encrypt(nonce,
                       (const uint8_t*)plainText.c_str(), len,
                       ct_ptr, tag);
        enc_time_us = micros() - t0;

        memcpy(ct_ptr + len, tag, CHA_TAG_LEN);
        payload_len = 1 + CHA_NONCE_LEN + len + CHA_TAG_LEN;

    // ASCON-AEAD128
    } else if (algo == 4) {
        uint8_t nonce[ASCON_NONCE_LEN];
        for (int i = 0; i < ASCON_NONCE_LEN; i++) nonce[i] = (uint8_t)random(0, 256);
        mqttPayload[0] = 4;
        memcpy(mqttPayload + 1, nonce, ASCON_NONCE_LEN);

        uint8_t *ct_ptr = mqttPayload + 1 + ASCON_NONCE_LEN;
        uint8_t  tag[ASCON_TAG_LEN];

        unsigned long t0 = micros();
        ascon128a_encrypt(ASCON_KEY_128, nonce,
                          (const uint8_t*)plainText.c_str(), len,
                          ct_ptr, tag);
        enc_time_us = micros() - t0;

        memcpy(ct_ptr + len, tag, ASCON_TAG_LEN);
        payload_len = 1 + ASCON_NONCE_LEN + len + ASCON_TAG_LEN;

    } else {
        Serial.printf("Algorithm n/a", algo);
        return false;
    }

    uint32_t heap_after     = ESP.getFreeHeap();
    uint32_t heap_min_after = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    
    // Info passed to serial monitor
    Serial.printf(
        "Sender: msg_id=%lu run_mode=%d payload_len=%d algorithm=%s"
        " enc_time_us=%lu heap_before=%lu heap_after=%lu heap_min=%lu\n",
        (unsigned long)msg_id, run_mode, len, ALGO_NAME[algo],
        (unsigned long)enc_time_us,
        (unsigned long)heap_before,
        (unsigned long)heap_after,
        (unsigned long)heap_min_after);

  // Publish binary to  TOPIC_DATA 
    bool pub_ok = mqtt.publish(TOPIC_DATA, mqttPayload, payload_len);
    if (!pub_ok) Serial.println("Sender: TOPIC_DATA publish failed");

    // Publish as human readable .json format to TOPIC_META
    char meta[512];
    snprintf(meta, sizeof(meta),
        "{"
          "\"msg_id\":%lu,"
          "\"ts_ms\":%lu,"
          "\"run_mode\":%d,"
          "\"plaintext_len\":%d,"
          "\"frame_bytes\":%d,"
          "\"enc\":%d,"
          "\"algorithm\":\"%s\","
          "\"enc_time_us\":%lu,"
          "\"free_heap\":%lu,"
          "\"min_free_heap\":%lu"
        "}",
        (unsigned long)msg_id,
        (unsigned long)millis(),
        run_mode, len, payload_len, algo,
        ALGO_NAME[algo],
        (unsigned long)enc_time_us,
        (unsigned long)ESP.getFreeHeap(),
        (unsigned long)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));

    mqtt.publish(TOPIC_META, meta);
    return pub_ok;
}

// MQQT helper functions
// If connection is lost, try to reconnect.
static void ensureMqtt() {
    while (!mqtt.connected()) {
        Serial.println("Connecting to MQTT...");
        if (mqtt.connect("esp32-sender")) {
            Serial.println("MQTT connected");
        } else {
            Serial.printf("MQTT failed rc=%d  retrying...\n", mqtt.state());
            delay(3000);
        }
    }
}

static void pumpMqtt(int n = 30) {
    for (int i = 0; i < n; i++) { mqtt.loop(); delay(100); }
}

static void publishMarker(const char *event, int mode, int total) {
    char m[256];
    snprintf(m, sizeof(m),
        "{\"event\":\"%s\",\"run_mode\":%d,\"run_label\":\"%s\","
        "\"total_planned\":%d,\"ts_ms\":%lu}",
        event, mode, (mode == 0 ? "ADAPTIVE" : ALGO_NAME[mode]),
        total, (unsigned long)millis());
    mqtt.publish(TOPIC_META, m);
    Serial.println(m);
    pumpMqtt(5);
}

// Setup
void setup() {
    Serial.begin(115200);
    delay(200);

    WiFi.begin(WIFI_SSID, WIFI_PASS);
    Serial.print("Connecting to WiFi");
    while (WiFi.status() != WL_CONNECTED) { delay(500); Serial.print("."); }
    Serial.println("\nWiFi connected");

    wifi_client.setCACert(AWS_ROOT_CA);
    wifi_client.setCertificate(AWS_DEVICE_CERT);
    wifi_client.setPrivateKey(AWS_PRIVATE_KEY);

    WiFi.setSleep(false);
    mqtt.setServer(AWS_IOT_ENDPOINT, AWS_IOT_PORT);
    mqtt.setBufferSize(sizeof(mqttPayload));
    mqtt.setKeepAlive(60);

    randomSeed(esp_random());
}

// Main Program Loop
// One execution then on run_done stops. (1500 messages)
static bool run_done = false;
void loop() {
    if (run_done) { delay(5000); return; }

    ensureMqtt();
    pumpMqtt();

    int mode       = STATIC_ALGORITHM;
    int total_msgs = (mode == 0) ? ADAPTIVE_MESSAGES : TOTAL_MESSAGES;
    int range      = MAX_PAYLOAD - MIN_PAYLOAD;

    Serial.printf("\n=== RUN START: mode=%d (%s)  messages=%d ===\n",
                  mode, (mode == 0 ? "ADAPTIVE" : ALGO_NAME[mode]), total_msgs);

    publishMarker("RUN_START", mode, total_msgs);

    static uint32_t msg_id = 0;

    for (int i = 0; i < total_msgs; i++) {
        msg_id++;
        ensureMqtt();
        // Goes from MIN_PAYLOAD to MAX_PAYLOAD so 256-2047 bytes

        int target_len = MIN_PAYLOAD + (int)((long)i * range / total_msgs);

        // Algorithm selection
        int algo;
        if (mode == 0) {
            if      (target_len <  ASCON_MAX_PAYLOAD)   algo = 4;
            else if (target_len <  CHACHA_MAX_PAYLOAD)  algo = 3;
            else                                         algo = 2;
        } else {
            algo = mode;
        }

        // Heap dump for memory analysis
        Serial.printf(
            "HeapSnapshot: msg_id=%lu i=%d/%d len=%d free=%lu min=%lu\n",
            (unsigned long)msg_id, i + 1, total_msgs, target_len,
            (unsigned long)ESP.getFreeHeap(),
            (unsigned long)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));

        String plain = buildPayload(msg_id, target_len);
        encryptAndPublish(msg_id, algo, plain, mode);

        // Keep MQTT alive.
        if ((i + 1) % 10 == 0) pumpMqtt(3);

        delay(200);   // delay to prevent aws broker from crashing
    }

    publishMarker("RUN_END", mode, total_msgs);
    // Final RUN Message
    run_done = true;
    Serial.printf("\nRUN COMPLETE  mode=%d  %d messages sent\n",
                  mode, total_msgs);
}
