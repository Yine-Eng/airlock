package io.github.yineeng.airlock.core.approval;

import io.github.yineeng.airlock.core.io.AtomicFiles;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Holds tool calls that need a person's approval, and lets each approved call through once.
 *
 * <p>The approvals folder has two parts with different owners:
 * <ul>
 *   <li>{@code requests/}: airlock writes one file per held call ({@link HeldCall}) for a person
 *       to review.</li>
 *   <li>{@code decisions/}: a person's approvals and rejections ({@link ApprovalDecision}),
 *       written by the {@code airlock approve} and {@code airlock reject} commands. airlock only
 *       reads this folder. It can, and should, be made read-only to the user airlock runs as, so
 *       that nothing running as that user (an upstream tool, for instance) can approve a call.</li>
 * </ul>
 *
 * <p>An approval lets a call through only if all of these hold:
 * <ul>
 *   <li>this process is holding a call under the decision's ref, and the decision's fingerprint is
 *       that call's: one changed character in the arguments makes it a different call;</li>
 *   <li>the call is still within its request lifetime, measured on this process's monotonic
 *       clock, which changing the system time does not affect;</li>
 *   <li>the approval was given after the call was held, not in the future, and no longer ago than
 *       the approval lifetime;</li>
 *   <li>it has not been used: using it forgets the held call, so the same call again is held anew
 *       and needs a new approval.</li>
 * </ul>
 * What this process holds lives in its memory, so nothing survives a restart.
 */
public final class ApprovalDesk {

    /** More held calls than this are refused rather than held, so a person is not flooded. */
    static final int MAX_HELD = 100;

    private static final Pattern REF = ApprovalJson.REF;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** What became of a call that needs approval. */
    public sealed interface Outcome permits Held, Approved, Rejected, Full {
    }

    /** The call is waiting for a person. {@code isNew} is false if it was already waiting. */
    public record Held(String ref, boolean isNew) implements Outcome {
    }

    /** A person approved exactly this call; it may go through now, once. */
    public record Approved(String ref, ApprovalDecision decision) implements Outcome {
    }

    /** A person rejected exactly this call. */
    public record Rejected(String ref, ApprovalDecision decision) implements Outcome {
    }

    /** Too many calls are already waiting; this one was not held. */
    public record Full() implements Outcome {
    }

    private record Entry(HeldCall call, long heldAtNanos) {
    }

    private final Path requests;
    private final Path decisions;
    private final String instance;
    private final ApprovalSettings settings;
    private final Clock clock;
    private final LongSupplier nanoTime;
    private final Consumer<String> warnings;
    /** The calls this process holds, by fingerprint, oldest first. */
    private final Map<String, Entry> held = new LinkedHashMap<>();

    ApprovalDesk(Path folder, String instance, ApprovalSettings settings, Clock clock, LongSupplier nanoTime,
            Consumer<String> warnings) throws IOException {
        this.requests = folder.resolve("requests");
        this.decisions = folder.resolve("decisions");
        this.instance = Objects.requireNonNull(instance, "instance");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.nanoTime = Objects.requireNonNull(nanoTime, "nanoTime");
        this.warnings = Objects.requireNonNull(warnings, "warnings");
        Files.createDirectories(requests);
        Files.createDirectories(decisions);
    }

    /**
     * Opens the approvals folder, creating its two parts if they are missing.
     *
     * @param warnings receives a line for each decision file that is ignored, and why
     */
    public static ApprovalDesk open(Path folder, ApprovalSettings settings, Consumer<String> warnings) throws IOException {
        byte[] id = new byte[6];
        RANDOM.nextBytes(id);
        return new ApprovalDesk(folder, HexFormat.of().formatHex(id), settings, Clock.systemUTC(), System::nanoTime,
                warnings);
    }

    /** This process's id, written into every call it holds. */
    public String instance() {
        return instance;
    }

    /** How long calls wait and approvals last. */
    public ApprovalSettings settings() {
        return settings;
    }

    /** Where decisions are read from. */
    public Path decisionsFolder() {
        return decisions;
    }

    /**
     * Whether this process can write to the decisions folder. If it can, so can anything else
     * running as the same user, and approvals are only as safe as everything that user runs.
     */
    public boolean decisionsWritable() {
        return Files.isWritable(decisions);
    }

    /**
     * Decides what happens to a call that the policy says needs approval: it is held for a person,
     * or let through once if a person approved exactly this call, or refused if a person rejected
     * it.
     *
     * @param fingerprint the call's fingerprint
     * @param newRef gives a fresh reference if the call is held for the first time
     * @throws IOException if a new held call cannot be written; it is then not held
     */
    public synchronized Outcome hold(CallFingerprint fingerprint, Supplier<String> newRef) throws IOException {
        String sha256 = fingerprint.sha256();
        Entry entry = held.get(sha256);
        if (entry != null && expired(entry)) {
            forget(sha256, entry);
            entry = null;
        }
        if (entry == null) {
            return holdNew(fingerprint, newRef.get());
        }

        String ref = entry.call().ref();
        Optional<ApprovalDecision> found = readDecision(ref);
        if (found.isEmpty()) {
            return new Held(ref, false);
        }
        ApprovalDecision decision = found.get();
        if (!decision.ref().equals(ref)) {
            warnings.accept("ignoring the decision in " + decisionFile(ref) + ": it names ref " + decision.ref());
            return new Held(ref, false);
        }
        if (!decision.sha256().equals(sha256)) {
            warnings.accept("ignoring the decision for ref " + ref + ": it is for a different call than the one"
                    + " held (was " + requestFile(ref) + " changed?)");
            return new Held(ref, false);
        }
        if (decision.verdict() == ApprovalDecision.Verdict.REJECT) {
            return new Rejected(ref, decision);
        }

        Instant now = clock.instant();
        if (decision.decidedAt().isBefore(entry.call().requestedAt())) {
            warnings.accept("ignoring the approval for ref " + ref + ": it is dated before the call was held");
            return new Held(ref, false);
        }
        if (decision.decidedAt().isAfter(now)) {
            warnings.accept("ignoring the approval for ref " + ref + ": it is dated in the future");
            return new Held(ref, false);
        }
        Instant approvalExpiry = decision.decidedAt().plus(settings.approvalTtl());
        if (!now.isBefore(approvalExpiry)) {
            warnings.accept("the approval for ref " + ref + " expired at " + approvalExpiry
                    + "; the call is still held and can be approved again");
            return new Held(ref, false);
        }
        forget(sha256, entry);
        return new Approved(ref, decision);
    }

    private Outcome holdNew(CallFingerprint fingerprint, String ref) throws IOException {
        if (!REF.matcher(Objects.requireNonNull(ref, "ref")).matches()) {
            throw new IllegalArgumentException("a ref must be 12 lowercase hex digits: " + ref);
        }
        if (held.size() >= MAX_HELD) {
            forgetExpired();
            if (held.size() >= MAX_HELD) {
                return new Full();
            }
        }
        HeldCall call = HeldCall.of(ref, instance, fingerprint, clock.instant(), settings.requestTtl());
        // Written before it is remembered: a call whose file cannot be written is not held at all.
        AtomicFiles.writeString(requestFile(ref), call.toJson());
        held.put(fingerprint.sha256(), new Entry(call, nanoTime.getAsLong()));
        return new Held(ref, true);
    }

    private boolean expired(Entry entry) {
        return nanoTime.getAsLong() - entry.heldAtNanos() >= settings.requestTtl().toNanos();
    }

    private void forgetExpired() {
        for (Iterator<Map.Entry<String, Entry>> it = held.entrySet().iterator(); it.hasNext();) {
            Map.Entry<String, Entry> e = it.next();
            if (expired(e.getValue())) {
                it.remove();
                deleteRequestFile(e.getValue().call().ref());
            }
        }
    }

    /** Forgets a held call: it was used, or it expired. */
    private void forget(String sha256, Entry entry) {
        held.remove(sha256);
        deleteRequestFile(entry.call().ref());
    }

    private void deleteRequestFile(String ref) {
        try {
            Files.deleteIfExists(requestFile(ref));
        } catch (IOException e) {
            // The call is forgotten in memory either way, which is what counts; the file is only for people.
            warnings.accept("cannot delete " + requestFile(ref) + ": " + e.getMessage());
        }
    }

    /** The decision for a ref, if a readable one exists. Unreadable decisions are reported and ignored. */
    private Optional<ApprovalDecision> readDecision(String ref) {
        Path file = decisionFile(ref);
        String json;
        try {
            json = Files.readString(file);
        } catch (NoSuchFileException e) {
            return Optional.empty();
        } catch (IOException e) {
            warnings.accept("ignoring " + file + ": cannot read it (" + e.getClass().getSimpleName() + ")");
            return Optional.empty();
        }
        try {
            return Optional.of(ApprovalDecision.parse(json, file.toString()));
        } catch (ApprovalFileException e) {
            warnings.accept("ignoring " + e.getMessage().replace("\n", " "));
            return Optional.empty();
        }
    }

    private Path requestFile(String ref) {
        return requests.resolve(ref + ".json");
    }

    private Path decisionFile(String ref) {
        return decisions.resolve(ref + ".json");
    }
}
