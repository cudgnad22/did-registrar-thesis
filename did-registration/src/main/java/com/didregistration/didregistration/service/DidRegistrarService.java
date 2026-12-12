package com.didregistration.didregistration.service;

import com.didregistration.didregistration.cheqd.CheqdModuleClient;
import com.didregistration.didregistration.cheqd.CheqdModuleException;
import com.didregistration.didregistration.cheqd.dto.PrepareResponse;
import com.didregistration.didregistration.cheqd.dto.SignatureItem;
import com.didregistration.didregistration.cheqd.dto.SubmitResponse;
import com.didregistration.didregistration.config.ApiKeyFilter;
import com.didregistration.didregistration.dto.dif.DifRequest;
import com.didregistration.didregistration.dto.dif.DifResponse;
import com.didregistration.didregistration.dto.dif.DifResult;
import com.didregistration.didregistration.entity.*;
import com.didregistration.didregistration.exception.DifException;
import com.didregistration.didregistration.repository.DidOperationRepository;
import com.didregistration.didregistration.repository.DidRepository;
import com.didregistration.didregistration.repository.DidSecretRepository;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import org.springframework.orm.ObjectOptimisticLockingFailureException;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.*;

/**
 * DID Registrar cho did:cheqd theo đặc tả DIF DID Registration, Client-managed Secret Mode.
 *
 * Mỗi thao tác gồm hai lần gọi CÙNG một endpoint:
 *   1. Client gửi yêu cầu (create: didDocument; update: did + didDocument; deactivate: did)
 *      -> didState.state = "action", action = "signPayload", kèm signingRequest và jobId
 *   2. Client gửi lại jobId + secret.signingResponse
 *      -> didState.state = "finished" (hoặc "failed")
 *
 * Ở Client-managed Secret Mode ứng dụng KHÔNG tiếp nhận và KHÔNG lưu khóa kiểm soát DID.
 *
 * Internal Secret Mode (options.clientSecretMode = false): Registrar tự sinh khóa Ed25519, tự ký và gửi giao dịch
 * trong MỘT lần gọi (didState.state = "finished").
 *   requestVerificationMethod      : các khóa cần sinh, mỗi khóa {id, type, purpose[]} (Verification Method Template)
 *   storeSecrets  (mặc định true)  : giữ khóa đã mã hóa để dùng cho update/deactivate; trả về secret.managementToken
 *   returnSecrets (mặc định false) : trả khóa bí mật (privateKeyJwk) trong didState.secret, đúng một lần
 *   rotateKey     (update)         : Registrar sinh khóa mới thay khóa đang giữ
 * update/deactivate ở Internal Secret Mode phải kèm secret.managementToken của DID đó.
 */
@Service
public class DidRegistrarService {

    private static final String METHOD = "cheqd";
    private static final String NETWORK = "testnet";
    private static final String ALG = "EdDSA";
    private static final String SET_DID_DOCUMENT = "setDidDocument";

    private final DidRepository didRepository;
    private final DidOperationRepository didOperationRepository;
    private final DidDocumentValidator validator;
    private final CheqdModuleClient cheqdModuleClient;
    private final ObjectMapper objectMapper;
    private final DidSecretRepository secretRepository;
    private final InternalKeyService keys;

    public DidRegistrarService(DidRepository didRepository,
                               DidOperationRepository didOperationRepository,
                               DidDocumentValidator validator,
                               CheqdModuleClient cheqdModuleClient,
                               ObjectMapper objectMapper,
                               DidSecretRepository secretRepository,
                               InternalKeyService keys) {
        this.didRepository = didRepository;
        this.didOperationRepository = didOperationRepository;
        this.validator = validator;
        this.cheqdModuleClient = cheqdModuleClient;
        this.objectMapper = objectMapper;
        this.secretRepository = secretRepository;
        this.keys = keys;
    }

    // =====================================================================
    // create()
    // =====================================================================

    public DifResult create(String methodParam, DifRequest req) {
        if (req.jobId() != null) return continueJob(req, OperationType.CREATE);

        String method = methodParam != null ? methodParam : req.method();
        if (!METHOD.equals(method)) {
            throw new DifException(400, "unsupportedMethod", "Chỉ hỗ trợ DID Method cheqd (method=cheqd), nhận được: " + method);
        }
        checkOptions(req.options());
        if (isInternal(req.options())) return createInternal(req);
        if (!(req.didDocument() instanceof Map<?, ?>)) {
            throw new DifException(400, "invalidDidDocument",
                    "Client-managed Secret Mode: didDocument (một object) chứa khóa công khai của Client là bắt buộc");
        }
        Map<String, Object> input = castMap(req.didDocument());

        // DID do Client chỉ định (did hoặc didDocument.id), nếu không thì Registrar sinh mới
        String did = req.did() != null ? req.did()
                : input.get("id") instanceof String id ? id
                : DidDocumentValidator.DID_PREFIX + UUID.randomUUID();
        validator.checkDidFormat(did);
        if (didRepository.findByDidString(did).isPresent()) {
            throw new DifException(400, "didAlreadyExists", "DID đã tồn tại: " + did, did);
        }

        Map<String, Object> didDocument = validator.normalize(input, did);
        validator.validate(didDocument, did);

        PrepareResponse prepared = prepare("create", did, didDocument);
        DidOperationEntity op = saveOperation(OperationType.CREATE, did, optionLabel(req.options()), didDocument, prepared);
        return actionResult(op, 200, null, null);
    }

    // =====================================================================
    // update()
    // =====================================================================

    public DifResult update(DifRequest req) {
        if (req.jobId() != null) return continueJob(req, OperationType.UPDATE);

        String did = requireDid(req.did());
        checkOptions(req.options());
        List<String> operations = req.didDocumentOperation() == null ? List.of(SET_DID_DOCUMENT) : req.didDocumentOperation();
        if (!operations.equals(List.of(SET_DID_DOCUMENT))) {
            throw new DifException(400, "unsupportedDidDocumentOperation",
                    "Chỉ hỗ trợ didDocumentOperation [\"setDidDocument\"], nhận được: " + operations, did);
        }

        // Đặc tả: didDocument của update là MẢNG object; chấp nhận thêm một object đơn lẻ
        Object value = req.didDocument();
        if (value instanceof List<?> list && list.size() == 1) value = list.get(0);
        if (isInternal(req.options())) {
            ensureUsable(did);
            return updateInternal(req, did, value);
        }
        if (!(value instanceof Map<?, ?>)) {
            throw new DifException(400, "invalidDidDocument",
                    "setDidDocument: didDocument phải là mảng gồm đúng một DID Document mới", did);
        }
        ensureUsable(did);

        Map<String, Object> didDocument = validator.normalize(castMap(value), did);
        validator.validate(didDocument, did);
        rejectUnchanged(did, didDocument);

        PrepareResponse prepared = prepare("update", did, didDocument);
        DidOperationEntity op = saveOperation(OperationType.UPDATE, did, null, didDocument, prepared);
        return actionResult(op, 200, null, null);
    }

    // =====================================================================
    // deactivate()
    // =====================================================================

    public DifResult deactivate(DifRequest req) {
        if (req.jobId() != null) return continueJob(req, OperationType.DEACTIVATE);

        String did = requireDid(req.did());
        checkOptions(req.options());
        if (req.didDocument() != null) {
            throw new DifException(400, "invalidRequest", "deactivate: không được gửi didDocument", did);
        }
        ensureUsable(did);
        if (isInternal(req.options())) return deactivateInternal(req, did);

        PrepareResponse prepared = prepare("deactivate", did, null);
        DidOperationEntity op = saveOperation(OperationType.DEACTIVATE, did, null, null, prepared);
        return actionResult(op, 200, null, null);
    }

    // =====================================================================
    // Lần gọi thứ hai: jobId + secret.signingResponse
    // =====================================================================

    private DifResult continueJob(DifRequest req, OperationType expectedType) {
        DidOperationEntity op = didOperationRepository.findById(req.jobId())
                .filter(o -> ApiKeyFilter.ownedByCurrentClient(o.getClientId())) // jobId của Client khác coi như không tồn tại
                .orElseThrow(() -> new DifException(400, "unknownJobId", "Không tìm thấy jobId: " + req.jobId()));
        if (op.getOperationType() != expectedType) {
            throw new DifException(400, "invalidJobId",
                    "jobId thuộc thao tác " + op.getOperationType() + ", không phải " + expectedType, op.getTargetDid());
        }

        switch (op.getState()) {
            case COMPLETED: return finishedFromRecord(op);
            case FAILED: return failedResult(op, 400, "operationFailed", op.getErrorMessage(), null);
            case SUBMITTING: return waitResult(op);
            default: break; // AWAITING_SIGNATURE
        }

        Object signingResponse = req.secret() == null ? null : req.secret().get("signingResponse");
        if (signingResponse == null) {
            // Client gọi lại với jobId nhưng chưa ký: trả lại yêu cầu ký hiện tại
            return actionResult(op, 200, null, null);
        }
        if (!(signingResponse instanceof Map<?, ?>)) {
            return actionResult(op, 400, "invalidSigningResponse", "secret.signingResponse phải là object");
        }

        // Ghép mỗi signingRequestN với khóa đã được yêu cầu (không tin kid do Client tự khai)
        List<SignatureItem> signatures = new ArrayList<>();
        List<String> signers = op.getRequiredSignerList();
        Map<String, Object> responses = castMap(signingResponse);
        for (int i = 0; i < signers.size(); i++) {
            String requestId = signingRequestId(i);
            if (!(responses.get(requestId) instanceof Map<?, ?> r)) {
                return actionResult(op, 400, "missingSignature", "Thiếu chữ ký cho " + requestId + " (" + signers.get(i) + ")");
            }
            Object kid = r.get("kid");
            Object alg = r.get("alg");
            if (kid != null && !signers.get(i).equals(kid)) {
                return actionResult(op, 400, "kidMismatch", requestId + ": kid phải là " + signers.get(i) + ", nhận được " + kid);
            }
            if (alg != null && !ALG.equals(alg)) {
                return actionResult(op, 400, "unsupportedAlgorithm", requestId + ": alg phải là " + ALG);
            }
            if (!(r.get("signature") instanceof String signature) || signature.isBlank()) {
                return actionResult(op, 400, "missingSignature", requestId + ": thiếu signature");
            }
            signatures.add(new SignatureItem(signers.get(i), signature));
        }

        return submitSigned(op, signatures);
    }

    /** Gửi chữ ký (của Client hoặc do Registrar ký ở Internal Secret Mode) cho module rồi cập nhật trạng thái thao tác */
    private DifResult submitSigned(DidOperationEntity op, List<SignatureItem> signatures) {
        // Chặn gửi trùng: nếu một yêu cầu khác cùng jobId đã chuyển sang SUBMITTING trước,
        // lần lưu này bị từ chối vì phiên bản bản ghi đã cũ
        op.markSubmitting();
        try {
            op = didOperationRepository.save(op);
        } catch (ObjectOptimisticLockingFailureException e) {
            return waitResult(op);
        }

        SubmitResponse result;
        try {
            // Gửi lại ĐÚNG DID Document và versionId đã dùng ở lần gọi đầu
            result = cheqdModuleClient.submit(
                    op.getOperationType().name().toLowerCase(), op.getTargetDid(),
                    readTree(op.getDidDocumentJson()), op.getVersionId(), signatures);
        } catch (CheqdModuleException e) {
            String message = e.getCode() + ": " + e.getMessage();
            if (e.getHttpStatus() == 400 || e.isRetryable()) {
                // Chữ ký sai / hạ tầng tạm lỗi: chưa có gì được ghi lên mạng, Client có thể gửi lại
                op.backToAwaitingSignature(message);
                didOperationRepository.save(op);
                return actionResult(op, e.isRetryable() ? 500 : 400, DifException.reasonOf(e.getCode()), e.getMessage());
            }
            op.markFailed(null, null, message);
            didOperationRepository.save(op);
            return failedResult(op, 400, DifException.reasonOf(e.getCode()), e.getMessage(), null);
        }

        if (!result.success()) {
            String message = "Ledger code " + result.code() + ": " + result.rawLog();
            op.markFailed(result.code(), result.txHash(), message);
            didOperationRepository.save(op);
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("ledgerCode", result.code());
            meta.put("txHash", result.txHash());
            return failedResult(op, 400, "ledgerRejected", result.rawLog(), meta);
        }

        applySuccess(op);
        op.markCompleted(result.txHash(), result.height());
        didOperationRepository.save(op);
        return finishedResult(op, result);
    }

    // =====================================================================
    // Internal Secret Mode (options.clientSecretMode = false)
    // =====================================================================

    /** Quan hệ xác minh dùng để KÝ; keyAgreement cần khóa trao đổi khóa (X25519) nên chưa hỗ trợ */
    private static final List<String> SIGNING_PURPOSES =
            List.of("authentication", "assertionMethod", "capabilityInvocation", "capabilityDelegation");
    private static final List<String> ALL_PURPOSES =
            List.of("authentication", "assertionMethod", "capabilityInvocation", "capabilityDelegation", "keyAgreement");
    private static final java.util.regex.Pattern KEY_FRAGMENT = java.util.regex.Pattern.compile("^[A-Za-z0-9._~-]{1,64}$");

    /** Một khóa Client yêu cầu Registrar sinh (Verification Method Template của đặc tả DIF, options.requestVerificationMethod) */
    private record KeyTemplate(String kid, String type, List<String> purpose) { }

    /** Khóa Registrar vừa sinh theo template */
    private record GeneratedKey(KeyTemplate template, KeyPair keyPair) { }

    private static boolean isInternal(Map<String, Object> options) {
        return options != null && Boolean.FALSE.equals(options.get("clientSecretMode"));
    }

    private static boolean flag(Map<String, Object> options, String name, boolean fallback) {
        Object v = options == null ? null : options.get(name);
        return v instanceof Boolean b ? b : fallback;
    }

    /**
     * Đọc options.requestVerificationMethod: mỗi phần tử {id?, type?, purpose[]}.
     * id mặc định là key-N kế tiếp; type mặc định JsonWebKey2020; purpose là các quan hệ xác minh dùng để ký.
     */
    private List<KeyTemplate> keyTemplates(Map<String, Object> options, String did, Set<String> takenIds) {
        Object value = options == null ? null : options.get("requestVerificationMethod");
        if (value == null) return List.of();
        if (!(value instanceof List<?> list)) {
            throw new DifException(400, "invalidOptions", "options.requestVerificationMethod phải là mảng Verification Method Template", did);
        }
        Set<String> taken = new HashSet<>(takenIds);
        int next = takenIds.stream().mapToInt(DidRegistrarService::keyIndex).max().orElse(0) + 1;
        List<KeyTemplate> out = new ArrayList<>();
        for (Object o : list) {
            if (!(o instanceof Map<?, ?> raw)) {
                throw new DifException(400, "invalidOptions", "Mỗi phần tử requestVerificationMethod phải là object {id, type, purpose}", did);
            }
            Map<String, Object> t = castMap(raw);
            String kid;
            if (t.get("id") == null) {
                while (taken.contains(did + "#key-" + next)) next++;
                kid = did + "#key-" + next++;
            } else {
                String id = String.valueOf(t.get("id"));
                kid = id.startsWith("#") ? did + id : id;
                if (!kid.startsWith(did + "#") || !KEY_FRAGMENT.matcher(kid.substring(did.length() + 1)).matches()) {
                    throw new DifException(400, "invalidOptions",
                            "requestVerificationMethod: id phải có dạng #tên (chữ, số, . _ ~ -), nhận được: " + id, did);
                }
            }
            if (!taken.add(kid)) throw new DifException(400, "invalidOptions", "requestVerificationMethod: trùng id " + kid, did);
            String type = t.get("type") == null ? "JsonWebKey2020" : String.valueOf(t.get("type"));
            if (!type.equals("JsonWebKey2020") && !type.equals("Ed25519VerificationKey2020")) {
                throw new DifException(400, "invalidOptions",
                        "requestVerificationMethod: type chỉ hỗ trợ JsonWebKey2020 hoặc Ed25519VerificationKey2020, nhận được: " + type, did);
            }
            if (!(t.get("purpose") instanceof List<?> ps) || ps.isEmpty()) {
                throw new DifException(400, "invalidOptions", kid + ": purpose phải là mảng quan hệ xác minh, không rỗng", did);
            }
            List<String> purpose = new ArrayList<>();
            for (Object p : ps) {
                String rel = String.valueOf(p);
                if ("keyAgreement".equals(rel)) {
                    throw new DifException(400, "unsupportedPurpose", kid + ": keyAgreement dùng khóa trao đổi khóa (X25519), "
                            + "Registrar hiện chỉ sinh khóa ký Ed25519", did);
                }
                if (!SIGNING_PURPOSES.contains(rel)) {
                    throw new DifException(400, "invalidOptions", kid + ": purpose không hợp lệ: " + rel, did);
                }
                if (!purpose.contains(rel)) purpose.add(rel);
            }
            out.add(new KeyTemplate(kid, type, purpose));
        }
        return out;
    }

    private static int keyIndex(String kid) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("#key-(\\d+)$").matcher(kid);
        return m.find() ? Integer.parseInt(m.group(1)) : 0;
    }

    private List<GeneratedKey> generate(List<KeyTemplate> templates) {
        List<GeneratedKey> out = new ArrayList<>();
        for (KeyTemplate t : templates) out.add(new GeneratedKey(t, keys.generate()));
        return out;
    }

    /** Thêm các khóa vừa sinh vào DID Document: Verification Method + các quan hệ trong purpose */
    @SuppressWarnings("unchecked")
    private static void addGenerated(Map<String, Object> doc, String did, List<GeneratedKey> generated) {
        List<Object> vms = new ArrayList<>(doc.get("verificationMethod") instanceof List<?> l ? l : List.of());
        for (GeneratedKey g : generated) {
            vms.add(publicVerificationMethod(did, g.template().kid(), g.template().type(), g.keyPair()));
            for (String rel : g.template().purpose()) {
                List<Object> refs = new ArrayList<>(doc.get(rel) instanceof List<?> r ? (List<Object>) r : List.of());
                refs.add(g.template().kid());
                doc.put(rel, refs);
            }
        }
        doc.put("verificationMethod", vms);
    }

    /** Khóa Registrar đang giữ của một DID: kid -> khóa bí mật */
    private Map<String, PrivateKey> heldKeys(DidSecretEntity stored, String did) {
        Map<String, PrivateKey> out = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : encryptedKeys(stored).entrySet()) {
            out.put(e.getKey(), InternalKeyService.privateFromPkcs8(keys.decrypt(e.getValue(), did)));
        }
        return out;
    }

    private Map<String, String> encryptedKeys(DidSecretEntity stored) {
        if (stored.getKeysJson() == null) return new LinkedHashMap<>(Map.of(stored.getKeyId(), stored.getEncryptedKey()));
        Map<String, String> out = new LinkedHashMap<>();
        castMap(objectMapper.readValue(stored.getKeysJson(), Map.class)).forEach((k, v) -> out.put(k, String.valueOf(v)));
        return out;
    }

    private Map<String, String> encryptAll(List<GeneratedKey> generated, String did) {
        Map<String, String> out = new LinkedHashMap<>();
        for (GeneratedKey g : generated) out.put(g.template().kid(), keys.encrypt(g.keyPair().getPrivate().getEncoded(), did));
        return out;
    }

    /** Khóa chính (cột key_id cũ): khóa authentication đầu tiên còn giữ */
    private static String primaryKey(Map<String, Object> doc, Map<String, String> held) {
        if (doc.get("authentication") instanceof List<?> auth) {
            for (Object a : auth) if (held.containsKey(String.valueOf(a))) return String.valueOf(a);
        }
        return held.keySet().iterator().next();
    }

    private static boolean hasAuthentication(List<KeyTemplate> templates) {
        return templates.stream().anyMatch(t -> t.purpose().contains("authentication"));
    }

    private List<Map<String, Object>> privateVerificationMethods(String did, List<GeneratedKey> generated) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (GeneratedKey g : generated) out.add(privateVerificationMethod(did, g.template(), g.keyPair()));
        return out;
    }

    /** Tạo DID: Registrar sinh các khóa theo template, dựng DID Document, tự ký và gửi giao dịch trong một lần gọi */
    private DifResult createInternal(DifRequest req) {
        keys.requireEnabled();
        Map<String, Object> options = req.options();
        boolean store = flag(options, "storeSecrets", true);
        boolean ret = flag(options, "returnSecrets", false);
        if (!store && !ret) {
            throw new DifException(400, "invalidOptions", "storeSecrets = false và returnSecrets = false: khóa sinh ra "
                    + "không được lưu cũng không được trả về, DID sẽ mất quyền kiểm soát ngay khi tạo");
        }
        Map<String, Object> input;
        if (req.didDocument() == null) input = new LinkedHashMap<>();
        else if (req.didDocument() instanceof Map<?, ?>) input = new LinkedHashMap<>(castMap(req.didDocument()));
        else throw new DifException(400, "invalidDidDocument", "didDocument phải là một object");
        List<String> keyFields = new ArrayList<>(ALL_PURPOSES);
        keyFields.add(0, "verificationMethod");
        for (String field : keyFields) {
            if (input.get(field) instanceof List<?> l && !l.isEmpty()) {
                throw new DifException(400, "invalidDidDocument", "Internal Secret Mode: Registrar tự sinh khóa, didDocument gửi lên "
                        + "không được có " + field + " (khai báo khóa trong options.requestVerificationMethod)");
            }
        }
        String did = req.did() != null ? req.did()
                : input.get("id") instanceof String id ? id
                : DidDocumentValidator.DID_PREFIX + UUID.randomUUID();
        validator.checkDidFormat(did);
        if (didRepository.findByDidString(did).isPresent()) {
            throw new DifException(400, "didAlreadyExists", "DID đã tồn tại: " + did, did);
        }

        List<KeyTemplate> templates = keyTemplates(options, did, Set.of());
        // Không khai báo khóa: một khóa key-1 cho authentication và assertionMethod
        if (templates.isEmpty()) templates = List.of(new KeyTemplate(did + "#key-1", "JsonWebKey2020", List.of("authentication", "assertionMethod")));
        if (!hasAuthentication(templates)) {
            throw new DifException(400, "invalidOptions", "Phải có ít nhất một khóa dùng cho authentication (khóa ký các thao tác trên DID)", did);
        }
        List<GeneratedKey> generated = generate(templates);
        input.put("id", did);
        input.put("verificationMethod", new ArrayList<>());
        addGenerated(input, did, generated);
        Map<String, Object> didDocument = validator.normalize(input, did);
        validator.validate(didDocument, did);

        PrepareResponse prepared = prepare("create", did, didDocument);
        DidOperationEntity op = saveOperation(OperationType.CREATE, did, optionLabel(options), didDocument, prepared);
        String token = store ? InternalKeyService.newManagementToken() : null;
        if (store) {
            // Lưu khóa TRƯỚC khi gửi giao dịch: giao dịch đã lên mạng thì khóa chắc chắn còn
            Map<String, String> encrypted = encryptAll(generated, did);
            String primary = primaryKey(didDocument, encrypted);
            secretRepository.save(new DidSecretEntity(did, primary, encrypted.get(primary),
                    objectMapper.writeValueAsString(encrypted), InternalKeyService.hashToken(token)));
        }
        Map<String, PrivateKey> available = new LinkedHashMap<>();
        generated.forEach(g -> available.put(g.template().kid(), g.keyPair().getPrivate()));
        DifResult result = internalOutcome(op, submitSigned(op, signAs(op, available)));
        if (!isFinished(result)) return result;

        Map<String, Object> secret = new LinkedHashMap<>();
        if (ret) secret.put("verificationMethod", privateVerificationMethods(did, generated));
        if (store) secret.put("managementToken", token);
        return withSecret(result, secret);
    }

    /**
     * Cập nhật bằng khóa Registrar giữ. didDocument là bản mới đầy đủ (có thể bỏ trống khi chỉ thêm khóa hoặc rotateKey):
     *   - khóa đang giữ: giữ lại, đổi quan hệ, hoặc gỡ (không có trong bản mới)
     *   - options.requestVerificationMethod: khóa mới Registrar sinh và gắn vào các quan hệ trong purpose
     *   - options.rotateKey: thay toàn bộ khóa bằng một khóa mới (authentication + assertionMethod)
     * Mọi Verification Method trong bản mới phải là khóa Registrar đang giữ hoặc vừa sinh.
     */
    @SuppressWarnings("unchecked")
    private DifResult updateInternal(DifRequest req, String did, Object value) {
        keys.requireEnabled();
        DidSecretEntity stored = authorize(did, req.secret());
        Map<String, Object> options = req.options();
        boolean rotate = flag(options, "rotateKey", false);
        boolean ret = flag(options, "returnSecrets", false);
        Map<String, Object> current = currentDocument(did);
        Map<String, PrivateKey> held = heldKeys(stored, did);

        Set<String> currentIds = new HashSet<>();
        Map<String, byte[]> currentPublic = new HashMap<>();
        for (Object o : current.get("verificationMethod") instanceof List<?> l ? l : List.of()) {
            Map<String, Object> vm = castMap((Map<?, ?>) o);
            currentIds.add(String.valueOf(vm.get("id")));
            currentPublic.put(String.valueOf(vm.get("id")), DidDocumentValidator.ed25519PublicKey(vm));
        }

        List<KeyTemplate> templates = new ArrayList<>(keyTemplates(options, did, currentIds));
        if (rotate && !templates.isEmpty()) {
            throw new DifException(400, "invalidOptions", "Dùng rotateKey hoặc requestVerificationMethod, không dùng cả hai", did);
        }
        Map<String, Object> input;
        if (value == null && (rotate || !templates.isEmpty())) input = new LinkedHashMap<>(current);
        else if (value instanceof Map<?, ?>) input = new LinkedHashMap<>(castMap(value));
        else throw new DifException(400, "invalidDidDocument",
                    "setDidDocument: didDocument phải là mảng gồm đúng một DID Document mới (thêm khóa hoặc rotateKey thì có thể bỏ trống)", did);
        if (rotate) {
            // Thay toàn bộ: bỏ mọi khóa cũ và quan hệ, Registrar sinh một khóa mới
            input.put("verificationMethod", new ArrayList<>());
            for (String rel : ALL_PURPOSES) input.remove(rel);
            templates.add(new KeyTemplate(did + "#key-" + (maxKeyIndex(current) + 1), "JsonWebKey2020", List.of("authentication", "assertionMethod")));
        }
        List<GeneratedKey> generated = generate(templates);
        addGenerated(input, did, generated);
        Map<String, Object> didDocument = validator.normalize(input, did);
        validator.validate(didDocument, did);
        if (didDocument.get("keyAgreement") instanceof List<?> ka && !ka.isEmpty()) {
            throw new DifException(400, "unsupportedPurpose", "Internal Secret Mode chưa hỗ trợ keyAgreement (cần khóa X25519)", did);
        }

        // Khóa trong bản mới: hoặc vừa sinh, hoặc là khóa đang giữ và không đổi khóa công khai
        Set<String> generatedIds = new HashSet<>();
        generated.forEach(g -> generatedIds.add(g.template().kid()));
        Set<String> keptIds = new LinkedHashSet<>();
        for (Object o : (List<?>) didDocument.get("verificationMethod")) {
            Map<String, Object> vm = castMap((Map<?, ?>) o);
            String id = String.valueOf(vm.get("id"));
            if (generatedIds.contains(id)) continue;
            if (!held.containsKey(id) || !currentIds.contains(id)
                    || !Arrays.equals(currentPublic.get(id), DidDocumentValidator.ed25519PublicKey(vm))) {
                throw new DifException(400, "keyNotHeld", "Internal Secret Mode: " + id + " không phải khóa Registrar đang giữ cho DID này; "
                        + "thêm khóa mới bằng options.requestVerificationMethod", did);
            }
            keptIds.add(id);
        }
        if (templates.isEmpty()) rejectUnchanged(did, didDocument);

        PrepareResponse prepared = prepare("update", did, didDocument);
        DidOperationEntity op = saveOperation(OperationType.UPDATE, did, null, didDocument, prepared);
        Map<String, PrivateKey> available = new LinkedHashMap<>(held);
        generated.forEach(g -> available.put(g.template().kid(), g.keyPair().getPrivate()));
        List<SignatureItem> signatures = signAs(op, available);
        Map<String, String> encryptedNew = encryptAll(generated, did);
        if (!generated.isEmpty()) {
            // Lưu khóa mới (chờ) TRƯỚC khi gửi giao dịch
            stored.setPendingKeysJson(objectMapper.writeValueAsString(encryptedNew));
            secretRepository.save(stored);
        }
        DifResult result = internalOutcome(op, submitSigned(op, signatures));
        if (!isFinished(result)) return result;

        // Mạng đã xác nhận: giữ các khóa còn trong DID Document và các khóa mới; khóa bị gỡ bỏ khỏi kho
        Map<String, String> encryptedOld = encryptedKeys(stored);
        Map<String, String> next = new LinkedHashMap<>();
        for (String id : keptIds) next.put(id, encryptedOld.get(id));
        next.putAll(encryptedNew);
        String primary = primaryKey(didDocument, next);
        stored.replaceKeys(primary, next.get(primary), objectMapper.writeValueAsString(next));
        secretRepository.save(stored);
        if (!ret || generated.isEmpty()) return result;
        return withSecret(result, new LinkedHashMap<>(Map.of("verificationMethod", privateVerificationMethods(did, generated))));
    }

    private DifResult deactivateInternal(DifRequest req, String did) {
        keys.requireEnabled();
        DidSecretEntity stored = authorize(did, req.secret());
        Map<String, PrivateKey> held = heldKeys(stored, did);
        PrepareResponse prepared = prepare("deactivate", did, null);
        DidOperationEntity op = saveOperation(OperationType.DEACTIVATE, did, null, null, prepared);
        DifResult result = internalOutcome(op, submitSigned(op, signAs(op, held)));
        // DID đã vô hiệu hóa vĩnh viễn: khóa không còn tác dụng, xóa khỏi kho
        if (isFinished(result)) secretRepository.delete(stored);
        return result;
    }

    /** Chỉ người có mã quản lý của DID mới được dùng khóa Registrar giữ */
    private DidSecretEntity authorize(String did, Map<String, Object> secret) {
        DidSecretEntity stored = secretRepository.findById(did).orElseThrow(() -> new DifException(400, "noStoredKey",
                "Registrar không giữ khóa của DID này (DID không tạo ở Internal Secret Mode với storeSecrets = true); "
                        + "hãy dùng Client-managed Secret Mode", did));
        Object token = secret == null ? null : secret.get("managementToken");
        if (!(token instanceof String t) || !InternalKeyService.tokenMatches(t, stored.getTokenHash())) {
            throw new DifException(403, "unauthorized", "Mã quản lý (secret.managementToken) không đúng hoặc bị thiếu", did);
        }
        return stored;
    }

    /** Ký đúng các khóa module yêu cầu; thiếu khóa nào thì đóng thao tác và báo lỗi */
    private List<SignatureItem> signAs(DidOperationEntity op, Map<String, PrivateKey> available) {
        byte[] payload = Base64.getDecoder().decode(op.getSerializedPayload());
        List<SignatureItem> signatures = new ArrayList<>();
        for (String signer : op.getRequiredSignerList()) {
            PrivateKey key = available.get(signer);
            if (key == null) {
                String message = "Internal Secret Mode: mạng yêu cầu chữ ký của " + signer + " nhưng Registrar không giữ khóa này";
                op.markFailed(null, null, message);
                didOperationRepository.save(op);
                throw new DifException(400, "keyNotHeld", message, op.getTargetDid());
            }
            signatures.add(new SignatureItem(signer, InternalKeyService.sign(key, payload)));
        }
        return signatures;
    }

    /** Client không ký lại được ở Internal Secret Mode: lỗi khi gửi (state = action) được đóng thành failed */
    private DifResult internalOutcome(DidOperationEntity op, DifResult result) {
        if (!"action".equals(result.body().didState().get("state"))) return result;
        Map<String, Object> meta = result.body().didRegistrationMetadata();
        String reason = String.valueOf(meta.getOrDefault("error", "submitFailed"));
        String message = String.valueOf(meta.getOrDefault("errorMessage", "Registrar không gửi được giao dịch"));
        op.markFailed(null, null, reason + ": " + message);
        didOperationRepository.save(op);
        return failedResult(op, result.httpStatus() >= 400 ? result.httpStatus() : 500, reason, message, null);
    }

    private static boolean isFinished(DifResult result) {
        return "finished".equals(result.body().didState().get("state"));
    }

    /** didState.secret chỉ có trong phản hồi này; Registrar không lưu lại để trả lần sau */
    private static DifResult withSecret(DifResult result, Map<String, Object> secret) {
        DifResponse body = result.body();
        Map<String, Object> didState = new LinkedHashMap<>(body.didState());
        didState.put("secret", secret);
        return new DifResult(result.httpStatus(),
                new DifResponse(body.jobId(), didState, body.didRegistrationMetadata(), body.didDocumentMetadata()));
    }

    private Map<String, Object> currentDocument(String did) {
        JsonNode resolved = cheqdModuleClient.resolve(did);
        JsonNode doc = resolved == null ? null : resolved.get("didDocument");
        if (doc == null) throw new DifException(400, "didNotFound", "Không đọc được DID Document hiện hành: " + did, did);
        return castMap(objectMapper.convertValue(doc, Map.class));
    }

    private static int maxKeyIndex(Map<String, Object> doc) {
        int max = 0;
        if (doc.get("verificationMethod") instanceof List<?> vms) {
            for (Object o : vms) {
                if (o instanceof Map<?, ?> vm) {
                    java.util.regex.Matcher m = java.util.regex.Pattern.compile("#key-(\\d+)$").matcher(String.valueOf(vm.get("id")));
                    if (m.find()) max = Math.max(max, Integer.parseInt(m.group(1)));
                }
            }
        }
        return max;
    }

    /** Verification Method công khai của khóa vừa sinh: JsonWebKey2020 (publicKeyJwk) hoặc Ed25519VerificationKey2020 (publicKeyMultibase) */
    private static Map<String, Object> publicVerificationMethod(String did, String kid, String type, KeyPair keyPair) {
        Map<String, Object> vm = new LinkedHashMap<>();
        vm.put("id", kid);
        vm.put("type", type);
        vm.put("controller", did);
        if ("Ed25519VerificationKey2020".equals(type)) vm.put("publicKeyMultibase", InternalKeyService.publicMultibase(keyPair));
        else vm.put("publicKeyJwk", InternalKeyService.publicJwk(keyPair));
        return vm;
    }

    /** Verification Method Private Data theo đặc tả: chỉ dùng cho returnSecrets (privateKeyJwk, kèm purpose) */
    private static Map<String, Object> privateVerificationMethod(String did, KeyTemplate template, KeyPair keyPair) {
        Map<String, Object> vm = new LinkedHashMap<>();
        vm.put("id", template.kid());
        vm.put("type", template.type());
        vm.put("controller", did);
        vm.put("purpose", template.purpose());
        vm.put("privateKeyJwk", InternalKeyService.privateJwk(keyPair));
        return vm;
    }

    // =====================================================================
    // Cập nhật cơ sở dữ liệu sau khi mạng xác nhận
    // =====================================================================

    private void applySuccess(DidOperationEntity op) {
        String did = op.getTargetDid();
        switch (op.getOperationType()) {
            case CREATE -> didRepository.save(new DidEntity(did, op.getLabel()));
            case UPDATE -> {
                DidEntity didEntity = findOrCreateDid(did);
                didEntity.touch();
                didRepository.save(didEntity);
            }
            case DEACTIVATE -> {
                DidEntity didEntity = findOrCreateDid(did);
                didEntity.setStatus(DidStatus.DEACTIVATED);
                didRepository.save(didEntity);
            }
        }
    }

    /** DID chưa từng đăng ký qua ứng dụng này (nhưng tồn tại trên mạng) thì tạo bản ghi khi cập nhật. */
    private DidEntity findOrCreateDid(String did) {
        return didRepository.findByDidString(did).orElseGet(() -> didRepository.save(new DidEntity(did, null)));
    }

    // =====================================================================
    // Dựng response theo đặc tả
    // =====================================================================

    private static String signingRequestId(int index) {
        return "signingRequest" + index;
    }

    /** didState.state = "action", action = "signPayload" với Signing Request Set */
    private DifResult actionResult(DidOperationEntity op, int httpStatus, String error, String errorMessage) {
        Map<String, Object> payload = new LinkedHashMap<>(); // dạng JSON "để tham khảo" (informational) theo đặc tả
        if (op.getDidDocumentJson() != null) payload.put("didDocument", readTree(op.getDidDocumentJson()));
        else payload.put("id", op.getTargetDid());
        payload.put("versionId", op.getVersionId());

        Map<String, Object> signingRequest = new LinkedHashMap<>();
        List<String> signers = op.getRequiredSignerList();
        for (int i = 0; i < signers.size(); i++) {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("payload", payload);
            r.put("serializedPayload", op.getSerializedPayload());
            r.put("kid", signers.get(i));
            r.put("alg", ALG);
            r.put("purpose", "authentication");
            signingRequest.put(signingRequestId(i), r);
        }

        Map<String, Object> didState = new LinkedHashMap<>();
        didState.put("state", "action");
        didState.put("action", "signPayload");
        didState.put("did", op.getTargetDid());
        didState.put("description", "Ký serializedPayload bằng khóa kid của từng signingRequest, "
                + "rồi gửi lại jobId kèm secret.signingResponse");
        didState.put("signingRequest", signingRequest);

        Map<String, Object> meta = registrationMetadata(op);
        if (error != null) {
            meta.put("error", error);
            meta.put("errorMessage", errorMessage);
        }
        return new DifResult(httpStatus, new DifResponse(op.getId(), didState, meta, Map.of()));
    }

    private DifResult waitResult(DidOperationEntity op) {
        Map<String, Object> didState = new LinkedHashMap<>();
        didState.put("state", "wait");
        didState.put("did", op.getTargetDid());
        didState.put("wait", "Giao dịch đang được gửi lên mạng cheqd, hãy gọi lại sau");
        didState.put("waitTime", 3000);
        return new DifResult(200, new DifResponse(op.getId(), didState, registrationMetadata(op), Map.of()));
    }

    private DifResult finishedResult(DidOperationEntity op, SubmitResponse result) {
        Map<String, Object> didState = new LinkedHashMap<>();
        didState.put("state", "finished");
        didState.put("did", op.getTargetDid());
        if (result.didDocument() != null) didState.put("didDocument", result.didDocument());

        Map<String, Object> meta = registrationMetadata(op);
        meta.put("txHash", result.txHash());
        meta.put("height", result.height());
        meta.put("durationMs", result.elapsedMs());

        Object docMeta = result.didDocumentMetadata() != null ? result.didDocumentMetadata() : Map.of();
        // HTTPS binding: create hoàn tất -> 201; update/deactivate -> 200
        int status = op.getOperationType() == OperationType.CREATE ? 201 : 200;
        return new DifResult(status, new DifResponse(null, didState, meta, docMeta));
    }

    /** Client gọi lại jobId của thao tác đã hoàn tất: trả kết quả đã lưu */
    private DifResult finishedFromRecord(DidOperationEntity op) {
        Map<String, Object> didState = new LinkedHashMap<>();
        didState.put("state", "finished");
        didState.put("did", op.getTargetDid());
        Map<String, Object> meta = registrationMetadata(op);
        meta.put("txHash", op.getTxHash());
        meta.put("height", op.getTxHeight());
        return new DifResult(200, new DifResponse(null, didState, meta, Map.of()));
    }

    private DifResult failedResult(DidOperationEntity op, int status, String reason, String description,
                                   Map<String, Object> extraMeta) {
        Map<String, Object> didState = new LinkedHashMap<>();
        didState.put("state", "failed");
        didState.put("did", op.getTargetDid());
        didState.put("reason", reason);
        didState.put("description", description);
        Map<String, Object> meta = registrationMetadata(op);
        if (extraMeta != null) meta.putAll(extraMeta);
        return new DifResult(status, new DifResponse(null, didState, meta, Map.of()));
    }

    private Map<String, Object> registrationMetadata(DidOperationEntity op) {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("method", METHOD);
        meta.put("network", NETWORK);
        meta.put("operation", op.getOperationType().name().toLowerCase());
        meta.put("operationId", op.getId());
        meta.put("versionId", op.getVersionId());
        return meta;
    }

    // =====================================================================
    // Helper
    // =====================================================================

    private PrepareResponse prepare(String operation, String did, Map<String, Object> didDocument) {
        JsonNode doc = didDocument == null ? null : objectMapper.valueToTree(didDocument);
        return cheqdModuleClient.prepare(operation, did, doc);
    }

    private DidOperationEntity saveOperation(OperationType type, String did, String label,
                                             Map<String, Object> didDocument, PrepareResponse prepared) {
        String json = didDocument == null ? null : objectMapper.writeValueAsString(didDocument);
        DidOperationEntity op = new DidOperationEntity(
                type, did, label, json, prepared.versionId(), prepared.signBytes(),
                prepared.requiredSigners(), ALG);
        op.assignClient(ApiKeyFilter.currentClientId());
        return didOperationRepository.save(op);
    }

    /** Options theo đặc tả: chỉ hỗ trợ clientSecretMode = true và network = testnet */
    private void checkOptions(Map<String, Object> options) {
        if (options == null) return;
        Object mode = options.get("clientSecretMode");
        if (mode != null && !(mode instanceof Boolean)) {
            throw new DifException(400, "invalidOptions", "options.clientSecretMode phải là true (Client-managed) hoặc false (Internal)");
        }
        for (String name : List.of("storeSecrets", "returnSecrets", "rotateKey")) {
            Object v = options.get(name);
            if (v == null) continue;
            if (!(v instanceof Boolean)) throw new DifException(400, "invalidOptions", "options." + name + " phải là true hoặc false");
            if (!Boolean.FALSE.equals(mode)) {
                throw new DifException(400, "invalidOptions",
                        "options." + name + " chỉ dùng với Internal Secret Mode (options.clientSecretMode = false)");
            }
        }
        if (options.get("requestVerificationMethod") != null && !Boolean.FALSE.equals(mode)) {
            throw new DifException(400, "invalidOptions",
                    "options.requestVerificationMethod chỉ dùng với Internal Secret Mode (options.clientSecretMode = false)");
        }
        Object network = options.get("network");
        if (network != null && !NETWORK.equals(network)) {
            throw new DifException(400, "unsupportedNetwork", "Chỉ hỗ trợ network = testnet (cheqd localnet)");
        }
    }

    private String optionLabel(Map<String, Object> options) {
        return options != null && options.get("label") instanceof String s ? s : null;
    }

    private String requireDid(String did) {
        if (did == null || did.isBlank()) throw new DifException(400, "invalidRequest", "did là bắt buộc");
        validator.checkDidFormat(did);
        return did;
    }

    /** Chặn thao tác trên DID đã vô hiệu hóa (theo bản ghi) hoặc đang có giao dịch chờ mạng. */
    private void ensureUsable(String did) {
        didRepository.findByDidString(did).ifPresent(d -> {
            if (d.getStatus() == DidStatus.DEACTIVATED) {
                throw new DifException(400, "didDeactivated", "DID đã bị vô hiệu hóa: " + did, did);
            }
        });
        if (didOperationRepository.existsByTargetDidAndState(did, DidOperationState.SUBMITTING)) {
            throw new DifException(400, "operationInProgress", "DID đang có giao dịch chờ mạng xác nhận", did);
        }
    }

    /**
     * Update gồm hai kiểu: thay khóa, hoặc sửa service mà giữ nguyên khóa. Cả hai đều phải làm DID Document
     * khác bản hiện hành; gửi lại y nguyên bản cũ chỉ tốn phí giao dịch nên bị từ chối ngay.
     * Không đọc được mạng thì bỏ qua bước này: lần gọi prepare ngay sau sẽ báo lỗi cụ thể.
     */
    private void rejectUnchanged(String did, Map<String, Object> didDocument) {
        JsonNode current;
        try {
            JsonNode resolved = cheqdModuleClient.resolve(did);
            current = resolved == null ? null : resolved.get("didDocument");
        } catch (CheqdModuleException e) {
            return;
        }
        if (current != null && current.equals(objectMapper.valueToTree(didDocument))) {
            throw new DifException(400, "noChange",
                    "DID Document mới giống hệt bản hiện hành trên mạng, không có gì để cập nhật", did);
        }
    }

    private JsonNode readTree(String json) {
        return json == null ? null : objectMapper.readTree(json);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object value) {
        return (Map<String, Object>) value;
    }
}