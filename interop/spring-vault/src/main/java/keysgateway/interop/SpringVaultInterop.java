// Spring Vault interoperability check (a test tool, never a gateway dependency).
//
// --scenario transit: VaultTransitTemplate against the mount `transit`: createKey, getKey, getKeys, encrypt, decrypt,
//   rotate, rewrap, key_version (Spring sends it as a JSON string), batches, configureKey and deleteKey.
// --scenario renew: what Spring Vault's session management and vault-java-driver 5.x do with
//   auth/token/renew-self and auth/token/lookup-self on the target, step by step, and whether the client keeps working.
//
// The token comes from KG_VAULT_TOKEN, never the command line, and is never printed. Output: one JSON object per line
// per step ({"step", "passed", "detail"}), then a summary line. Warnings that the libraries log are reported as steps
// of their own ("log: ..."), with their text only.

package keysgateway.interop;

import java.io.File;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import com.bettercloud.vault.SslConfig;
import com.bettercloud.vault.Vault;
import com.bettercloud.vault.VaultConfig;
import com.bettercloud.vault.response.AuthResponse;
import com.bettercloud.vault.response.LookupResponse;

import org.springframework.core.io.FileSystemResource;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;
import org.springframework.vault.authentication.ClientAuthentication;
import org.springframework.vault.authentication.LifecycleAwareSessionManager;
import org.springframework.vault.authentication.LifecycleAwareSessionManagerSupport.FixedTimeoutRefreshTrigger;
import org.springframework.vault.authentication.LoginToken;
import org.springframework.vault.authentication.LoginTokenAdapter;
import org.springframework.vault.authentication.SimpleSessionManager;
import org.springframework.vault.authentication.TokenAuthentication;
import org.springframework.vault.client.ClientHttpRequestFactoryFactory;
import org.springframework.vault.client.VaultClient;
import org.springframework.vault.client.VaultEndpoint;
import org.springframework.vault.core.VaultTemplate;
import org.springframework.vault.core.VaultTransitOperations;
import org.springframework.vault.support.Ciphertext;
import org.springframework.vault.support.ClientOptions;
import org.springframework.vault.support.Plaintext;
import org.springframework.vault.support.SslConfiguration;
import org.springframework.vault.support.VaultDecryptionResult;
import org.springframework.vault.support.VaultEncryptionResult;
import org.springframework.vault.support.VaultTransitContext;
import org.springframework.vault.support.VaultTransitKey;
import org.springframework.vault.support.VaultTransitKeyConfiguration;

public final class SpringVaultInterop {

    private static final List<Map<String, Object>> RESULTS = new ArrayList<>();
    private static final List<String> LOGGED = new CopyOnWriteArrayList<>();

    // vault-java-driver's jar has no Implementation-Version; keep in step with pom.xml.
    private static final String DRIVER_VERSION = "5.1.0";

    private SpringVaultInterop() {
    }

    @FunctionalInterface
    private interface Body {
        String run() throws Exception;
    }

    public static void main(String[] args) throws Exception {
        String addr = null, caCert = null, target = null, scenario = "transit", prefix = "spring";
        for (int i = 0; i + 1 < args.length; i += 2) {
            switch (args[i]) {
                case "--addr" -> addr = args[i + 1];
                case "--cacert" -> caCert = args[i + 1];
                case "--target" -> target = args[i + 1];
                case "--scenario" -> scenario = args[i + 1];
                case "--prefix" -> prefix = args[i + 1];
                default -> throw new IllegalArgumentException("unknown option " + args[i]);
            }
        }
        if (addr == null || target == null || !(scenario.equals("transit") || scenario.equals("renew"))) {
            System.err.println("usage: --addr <url> --target gateway|openbao|vault [--cacert <pem>] [--scenario transit|renew]");
            System.exit(2);
        }
        String token = System.getenv("KG_VAULT_TOKEN");
        if (token == null || token.isEmpty()) {
            throw new IllegalStateException("KG_VAULT_TOKEN is not set");
        }
        captureWarnings(token);

        SslConfiguration ssl = caCert == null ? SslConfiguration.unconfigured()
                : SslConfiguration.forTrustStore(SslConfiguration.KeyStoreConfiguration.of(
                        new FileSystemResource(caCert), null, SslConfiguration.PEM_KEYSTORE_TYPE));
        ClientHttpRequestFactory factory = ClientHttpRequestFactoryFactory.create(new ClientOptions(), ssl);
        VaultEndpoint endpoint = VaultEndpoint.from(URI.create(addr));

        if (scenario.equals("transit")) {
            transit(new VaultTemplate(endpoint, factory, new SimpleSessionManager(new TokenAuthentication(token))), prefix);
        } else {
            renew(endpoint, factory, token, addr, caCert);
        }

        for (String w : LOGGED) {
            RESULTS.add(result("log: " + w.split(":", 2)[0], true, w));
        }
        boolean passed = true;
        for (Map<String, Object> r : RESULTS) {
            System.out.println(json(r));
            passed &= (Boolean) r.get("passed");
        }
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("summary", true);
        summary.put("client", "Spring Vault " + VaultTemplate.class.getPackage().getImplementationVersion()
                + " / vault-java-driver " + DRIVER_VERSION);
        summary.put("target", target);
        summary.put("scenario", scenario);
        summary.put("passed", passed);
        summary.put("steps", RESULTS.size());
        System.out.println(json(summary));
        System.exit(passed ? 0 : 1);
    }

    // ------------------------------------------------------------------------------------------------------ transit

    private static void transit(VaultTemplate template, String prefix) {
        VaultTransitOperations transit = template.opsForTransit("transit");
        String key = prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
        String plain = "transit spring vault interop";
        String[] ct = new String[2];
        List<Ciphertext> batch = new ArrayList<>();

        step("create_key", () -> {
            // createKey(name) sends POST keys/<name> without a body.
            transit.createKey(key);
            return "created";
        });
        step("get_key", () -> {
            VaultTransitKey k = transit.getKey(key);
            expect(k != null && "aes256-gcm96".equals(k.getType()) && k.getLatestVersion() == 1, "type/latest_version");
            expect(k.getKeys().keySet().equals(java.util.Set.of("1")) && k.supportsEncryption() && k.supportsDecryption(), "versions");
            expect(!k.isDeletionAllowed() && !k.isDerived() && !k.isExportable() && k.getMinDecryptionVersion() == 1, "settings");
            return "VaultTransitKey: aes256-gcm96, version 1";
        });
        step("get_keys", () -> {
            expect(transit.getKeys().contains(key), "not listed");
            return "listed (GET keys?list=true)";
        });
        step("encrypt", () -> {
            ct[0] = transit.encrypt(key, plain);
            expect(versionOf(ct[0]) == 1, "version");
            return "vault:v1";
        });
        step("decrypt", () -> {
            expect(plain.equals(transit.decrypt(key, ct[0])), "plaintext differs");
            return "round trip";
        });
        step("decrypt_context_ignored", () -> {
            byte[] back = transit.decrypt(key, ct[0], VaultTransitContext.fromContext("ctx".getBytes(StandardCharsets.UTF_8)));
            expect(plain.equals(new String(back, StandardCharsets.UTF_8)), "plaintext differs");
            return "context on a non-derived key ignored";
        });
        step("rotate", () -> {
            transit.rotate(key);
            VaultTransitKey k = transit.getKey(key);
            expect(k != null && k.getLatestVersion() == 2 && k.getKeys().size() == 2, "versions");
            return "latest_version 2";
        });
        step("encrypt_key_version_string", () -> {
            // Spring Vault sends "key_version": "1", a JSON string.
            String c = transit.encrypt(key, plain.getBytes(StandardCharsets.UTF_8), VaultTransitContext.builder().keyVersion(1).build());
            expect(versionOf(c) == 1, "version");
            return "vault:v1 with \"key_version\": \"1\"";
        });
        step("rewrap", () -> {
            ct[1] = transit.rewrap(key, ct[0]);
            expect(versionOf(ct[1]) == 2 && plain.equals(transit.decrypt(key, ct[1])), "version/round trip");
            return "v1 -> v2, round trip";
        });
        step("rewrap_key_version_string", () -> {
            String c = transit.rewrap(key, ct[1], VaultTransitContext.builder().keyVersion(1).build());
            expect(versionOf(c) == 1, "version");
            return "v2 -> v1 with \"key_version\": \"1\"";
        });
        step("batch_encrypt", () -> {
            List<VaultEncryptionResult> r = transit.encrypt(key, List.of(Plaintext.of("one"), Plaintext.of("two"), Plaintext.of("three")));
            expect(r.size() == 3, "count");
            for (VaultEncryptionResult e : r) {
                expect(e.isSuccessful() && versionOf(e.get().getCiphertext()) == 2, "item");
                batch.add(e.get());
            }
            return "3 items, vault:v2";
        });
        step("batch_decrypt", () -> {
            List<VaultDecryptionResult> r = transit.decrypt(key, batch);
            expect(r.size() == 3 && "one".equals(r.get(0).getAsString()) && "three".equals(r.get(2).getAsString()), "plaintexts");
            return "3 items, round trip";
        });
        step("batch_rewrap", () -> {
            List<VaultEncryptionResult> r = transit.rewrap(key, List.of(Ciphertext.of(ct[0]), Ciphertext.of(ct[1])));
            expect(r.size() == 2 && r.stream().allMatch(e -> e.isSuccessful() && versionOf(e.get().getCiphertext()) == 2), "items");
            return "2 items -> v2";
        });
        step("batch_partial_failure", () -> {
            // Vault answers 400 for a batch with a failed item; Spring Vault's write() throws on any 4xx.
            try {
                List<VaultDecryptionResult> r = transit.decrypt(key, List.of(Ciphertext.of(ct[1]), Ciphertext.of(tamper(ct[1]))));
                return "no exception: item 0 " + r.get(0).isSuccessful() + ", item 1 " + r.get(1).isSuccessful();
            } catch (RuntimeException e) {
                expect(e.getMessage() != null && e.getMessage().contains("400"), "not a 400: " + describe(e));
                return "exception with status 400: " + e.getClass().getSimpleName();
            }
        });
        step("decrypt_tampered", () -> {
            try {
                transit.decrypt(key, tamper(ct[1]));
            } catch (RuntimeException e) {
                expect(e.getMessage() != null && e.getMessage().contains("message authentication failed"), describe(e));
                return e.getClass().getSimpleName() + " 'cipher: message authentication failed'";
            }
            throw new IllegalStateException("tampered ciphertext decrypted");
        });
        step("configure_key", () -> {
            transit.configureKey(key, VaultTransitKeyConfiguration.builder().minDecryptionVersion(2).build());
            VaultTransitKey k = transit.getKey(key);
            expect(k != null && k.getMinDecryptionVersion() == 2 && k.getKeys().size() == 1, "config not applied");
            try {
                transit.decrypt(key, ct[0]);
            } catch (RuntimeException e) {
                expect(e.getMessage() != null && e.getMessage().contains("disallowed by policy (too old)"), describe(e));
                return "min_decryption_version 2, v1 refused (too old)";
            }
            throw new IllegalStateException("v1 ciphertext decrypted");
        });
        step("delete_key", () -> {
            transit.configureKey(key, VaultTransitKeyConfiguration.builder().deletionAllowed(true).build());
            transit.deleteKey(key);
            expect(transit.getKey(key) == null, "deleted key still readable");
            return "deleted, getKey null";
        });
    }

    // -------------------------------------------------------------------------------------------------------- renew

    private static void renew(VaultEndpoint endpoint, ClientHttpRequestFactory factory, String token, String addr, String caCert) {
        VaultClient client = VaultClient.builder().endpoint(endpoint).requestFactory(factory).build();
        ThreadPoolTaskScheduler scheduler = new ThreadPoolTaskScheduler();
        scheduler.setDaemon(true);
        scheduler.initialize();

        step("spring_self_lookup", () -> {
            // What the session manager learns about a configured token: lookup-self's renewable and ttl.
            LoginToken t = new LoginTokenAdapter(new TokenAuthentication(token), client).login();
            return "renewable " + t.isRenewable() + ", lease " + t.getLeaseDuration().toSeconds() + " s, type " + t.getType();
        });

        // The default setup (as Spring Cloud Vault's TOKEN authentication): a static token, self-lookup enabled.
        LifecycleAwareSessionManager standard = new LifecycleAwareSessionManager(new TokenAuthentication(token), scheduler, client);
        List<String> standardEvents = listen(standard);
        VaultTransitOperations transit = new VaultTemplate(endpoint, factory, standard).opsForTransit("transit");
        String key = "spring-renew-" + UUID.randomUUID().toString().substring(0, 8);
        step("spring_default_session", () -> {
            transit.createKey(key);
            String c = transit.encrypt(key, "renew");
            expect("renew".equals(transit.decrypt(key, c)), "round trip");
            Thread.sleep(2000);
            return "works; events " + standardEvents;
        });
        step("spring_renewToken_explicit", () -> {
            // renewToken() posts auth/token/renew-self and reads the response's `auth` block.
            boolean renewed = standard.renewToken();
            String c = transit.encrypt(key, "after renew");
            expect("after renew".equals(transit.decrypt(key, c)), "round trip after renew");
            return "renewToken() " + renewed + "; still works afterwards; events " + standardEvents;
        });

        // A token the session manager believes renewable (as from a login with a TTL): the scheduler renews it.
        ClientAuthentication renewable = () -> LoginToken.renewable(token.toCharArray(), Duration.ofSeconds(6));
        LifecycleAwareSessionManager scheduled = new LifecycleAwareSessionManager(renewable, scheduler, client,
                new FixedTimeoutRefreshTrigger(Duration.ofSeconds(3), Duration.ofSeconds(1)));
        List<String> scheduledEvents = listen(scheduled);
        VaultTransitOperations transit2 = new VaultTemplate(endpoint, factory, scheduled).opsForTransit("transit");
        step("spring_scheduled_renewal", () -> {
            String c = transit2.encrypt(key, "scheduled");
            Thread.sleep(8000);
            expect("scheduled".equals(transit2.decrypt(key, c)), "round trip after the scheduled renewal");
            return "still works after 8 s; events " + scheduledEvents;
        });

        step("cleanup", () -> {
            transit.configureKey(key, VaultTransitKeyConfiguration.builder().deletionAllowed(true).build());
            transit.deleteKey(key);
            return "key deleted";
        });

        Vault driver;
        try {
            VaultConfig config = new VaultConfig().address(addr).token(token).engineVersion(1);
            if (caCert != null) {
                config.sslConfig(new SslConfig().pemFile(new File(caCert)).verify(true).build());
            }
            driver = new Vault(config.build());
        } catch (Exception e) {
            step("driver_config", () -> {
                throw e;
            });
            return;
        }
        step("driver_lookupSelf", () -> {
            LookupResponse r = driver.auth().lookupSelf();
            return "status " + r.getRestResponse().getStatus() + ", ttl " + r.getTTL() + ", renewable " + r.isRenewable()
                    + ", policies " + r.getPolicies();
        });
        step("driver_renewSelf", () -> {
            AuthResponse r = driver.auth().renewSelf();
            String clientToken = r.getAuthClientToken();
            return "status " + r.getRestResponse().getStatus() + ", auth.client_token "
                    + (clientToken == null ? "null" : clientToken.equals(token) ? "= the token" : "other value")
                    + ", lease_duration " + r.getAuthLeaseDuration() + ", renewable " + r.isAuthRenewable()
                    + ", policies " + r.getAuthPolicies();
        });
        scheduler.shutdown();
    }

    private static List<String> listen(LifecycleAwareSessionManager manager) {
        List<String> events = new CopyOnWriteArrayList<>();
        manager.addAuthenticationListener(e -> events.add(e.getClass().getSimpleName()));
        manager.addErrorListener(e -> events.add(e.getClass().getSimpleName() + "(" + causes(e.getException()) + ")"));
        return events;
    }

    // ------------------------------------------------------------------------------------------------------ helpers

    private static void step(String name, Body body) {
        try {
            RESULTS.add(result(name, true, body.run()));
        } catch (Exception | AssertionError e) {
            String text = causes(e);
            RESULTS.add(result(name, false, text.length() > 400 ? text.substring(0, 400) : text));
        }
    }

    private static Map<String, Object> result(String name, boolean passed, String detail) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("step", name);
        r.put("passed", passed);
        r.put("detail", detail);
        return r;
    }

    private static void expect(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static int versionOf(String ciphertext) {
        expect(ciphertext.startsWith("vault:v"), "not a vault ciphertext");
        return Integer.parseInt(ciphertext.split(":")[1].substring(1));
    }

    // The same ciphertext with the last byte of its tag flipped (still valid Base64 of the same length).
    private static String tamper(String ciphertext) {
        int colon = ciphertext.lastIndexOf(':');
        byte[] raw = Base64.getDecoder().decode(ciphertext.substring(colon + 1));
        raw[raw.length - 1] ^= 0x01;
        return ciphertext.substring(0, colon + 1) + Base64.getEncoder().encodeToString(raw);
    }

    private static String describe(Throwable e) {
        String text = e.getClass().getSimpleName() + ": " + firstLine(e.getMessage());
        return text.length() > 300 ? text.substring(0, 300) : text;
    }

    // The exception and its causes, each as "Type: first line of the message".
    private static String causes(Throwable e) {
        StringBuilder b = new StringBuilder();
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            b.append(b.length() == 0 ? "" : " <- ").append(t.getClass().getSimpleName()).append(": ").append(firstLine(t.getMessage()));
        }
        return b.toString();
    }

    private static String firstLine(String s) {
        if (s == null) {
            return "";
        }
        String line = s.replace("\r", " ").replace("\n", " ");
        return line.length() > 240 ? line.substring(0, 240) : line;
    }

    // Library warnings (JUL, which commons-logging uses when nothing else is configured), with the token masked.
    private static void captureWarnings(String token) {
        Logger root = Logger.getLogger("");
        root.addHandler(new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
                    String text = record.getLoggerName() + ": " + firstLine(record.getMessage())
                            + (record.getThrown() == null ? "" : " [" + describe(record.getThrown()) + "]");
                    LOGGED.add(text.replace(token, "<token>"));
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        });
    }

    private static String json(Map<String, Object> map) {
        StringBuilder b = new StringBuilder("{");
        for (Map.Entry<String, Object> e : map.entrySet()) {
            if (b.length() > 1) {
                b.append(", ");
            }
            b.append('"').append(e.getKey()).append("\": ");
            Object v = e.getValue();
            if (v instanceof Boolean || v instanceof Number) {
                b.append(v);
            } else {
                b.append('"').append(String.valueOf(v).replace("\\", "\\\\").replace("\"", "\\\"")).append('"');
            }
        }
        return b.append('}').toString();
    }
}
