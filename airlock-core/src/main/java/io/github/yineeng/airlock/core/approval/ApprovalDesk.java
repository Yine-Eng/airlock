package io.github.yineeng.airlock.core.approval;

import io.github.yineeng.airlock.core.io.AtomicFiles;
import io.github.yineeng.airlock.core.io.NewFiles;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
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
 *
 * <p>A decision that can never count (an approval that expired unused, one dated before the call
 * was held, one for a different call or ref, a file that is not a valid decision, or one that
 * someone else could have changed, see {@link OthersCanChange}) would block
 * its ref for good: airlock cannot delete it, and a person cannot replace it. The call is then held
 * again under a new ref, in a new request file that names the old ref, with a fresh request
 * lifetime. A decision that may still count later (a file that cannot be opened right now, or an
 * approval dated in the future) leaves the call under its ref.
 *
 * <p>What this process holds lives in its memory, so nothing survives a restart.
 */
public final class ApprovalDesk {

    /** More held calls than this are refused rather than held, so a person is not flooded. */
    static final int MAX_HELD = 100;

    private static final Pattern REF = ApprovalJson.REF;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** What became of a call that needs approval. */
    public sealed interface Outcome permits Held, Approved, Rejected, Full {
    }

    /**
     * The call is waiting for a person. {@code isNew} is false if it was already waiting under this
     * ref. {@code replaces} is the ref it waited under before, if a decision on that one could never
     * count; otherwise null.
     */
    public record Held(String ref, boolean isNew, String replaces) implements Outcome {

        public Held(String ref, boolean isNew) {
            this(ref, isNew, null);
        }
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

    /** What reading a ref's decision file found. */
    private sealed interface DecisionFile {
    }

    /** No decision yet. */
    private record NoDecision() implements DecisionFile {
    }

    /** The file exists but cannot be opened now; that may change. */
    private record Unopenable() implements DecisionFile {
    }

    /** The file was read, but it is not a valid decision; it never will be. */
    private record Invalid(String problems) implements DecisionFile {
    }

    /** Someone else could have changed the file, so what it says may not be the person's decision. */
    private record Changeable(String reasons) implements DecisionFile {
    }

    private record Found(ApprovalDecision decision) implements DecisionFile {
    }

    private final Path requests;
    private final Path decisions;
    private final String instance;
    private final ApprovalSettings settings;
    private final Clock clock;
    private final LongSupplier nanoTime;
    private final Consumer<String> warnings;
    private final OthersCanChange othersCanChange;
    /** The calls this process holds, by fingerprint, oldest first. */
    private final Map<String, Entry> held = new LinkedHashMap<>();

    ApprovalDesk(Path folder, String instance, ApprovalSettings settings, Clock clock, LongSupplier nanoTime,
            OthersCanChange othersCanChange, Consumer<String> warnings) throws IOException {
        this.requests = requestsIn(folder);
        this.decisions = decisionsIn(folder);
        this.instance = Objects.requireNonNull(instance, "instance");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.nanoTime = Objects.requireNonNull(nanoTime, "nanoTime");
        this.othersCanChange = Objects.requireNonNull(othersCanChange, "othersCanChange");
        Objects.requireNonNull(warnings, "warnings");
        // Warnings quote text from files others wrote: every one is put on one line, whoever receives it.
        this.warnings = message -> warnings.accept(LogText.oneLine(message));
        NewFiles.createFolders(requests);
        NewFiles.createFolders(decisions);
    }

    /** The requests folder inside an approvals folder, for checking it before it is opened. */
    public static Path requestsIn(Path folder) {
        return folder.resolve("requests");
    }

    /** The decisions folder inside an approvals folder, for checking it before it is opened. */
    public static Path decisionsIn(Path folder) {
        return folder.resolve("decisions");
    }

    /**
     * Opens the approvals folder, creating its two parts if they are missing.
     *
     * @param othersCanChange checks each decision file before it is read
     * @param warnings receives a line for each decision file that is ignored, and why; each is one
     *     line, with any text quoted from a file escaped by {@link LogText#oneLine}
     */
    public static ApprovalDesk open(Path folder, ApprovalSettings settings, OthersCanChange othersCanChange,
            Consumer<String> warnings) throws IOException {
        byte[] id = new byte[6];
        RANDOM.nextBytes(id);
        return new ApprovalDesk(folder, HexFormat.of().formatHex(id), settings, Clock.systemUTC(), System::nanoTime,
                othersCanChange, warnings);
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
        ApprovalDecision decision;
        switch (readDecision(ref)) {
            case NoDecision none -> {
                return new Held(ref, false);
            }
            case Unopenable unopenable -> {
                return new Held(ref, false); // reported by readDecision; it may open next time
            }
            case Invalid invalid -> {
                return holdAgain(fingerprint, entry, newRef, "its decision file is not valid: " + invalid.problems());
            }
            case Changeable changeable -> {
                return holdAgain(fingerprint, entry, newRef, "its decision file is ignored, because someone else could"
                        + " have changed it: " + changeable.reasons());
            }
            case Found found -> decision = found.decision();
        }
        if (!decision.ref().equals(ref)) {
            return holdAgain(fingerprint, entry, newRef, "its decision file names ref " + decision.ref());
        }
        if (!decision.sha256().equals(sha256)) {
            return holdAgain(fingerprint, entry, newRef, "its decision is for a different call than the one held (was "
                    + requestFile(ref) + " changed?)");
        }
        if (decision.verdict() == ApprovalDecision.Verdict.REJECT) {
            return new Rejected(ref, decision);
        }

        Instant now = clock.instant();
        if (decision.decidedAt().isBefore(entry.call().requestedAt())) {
            return holdAgain(fingerprint, entry, newRef, "its approval is dated before the call was held");
        }
        if (decision.decidedAt().isAfter(now)) {
            warnings.accept("ignoring the approval for ref " + ref + " for now: it is dated in the future");
            return new Held(ref, false);
        }
        Instant approvalExpiry = decision.decidedAt().plus(settings.approvalTtl());
        if (!now.isBefore(approvalExpiry)) {
            return holdAgain(fingerprint, entry, newRef, "its approval expired at " + approvalExpiry + " unused");
        }
        forget(sha256, entry);
        return new Approved(ref, decision);
    }

    /**
     * Holds a call again under a fresh ref, because the decision on its current ref can never count.
     * It keeps its place: this works even when {@link #MAX_HELD} calls are held. The new request
     * file is written before the old one is deleted; if writing fails, the call stays held under
     * its old ref.
     *
     * @throws IOException if the new request file cannot be written
     */
    private Outcome holdAgain(CallFingerprint fingerprint, Entry entry, Supplier<String> newRef, String why)
            throws IOException {
        String oldRef = entry.call().ref();
        String ref = requireRef(newRef.get());
        if (ref.equals(oldRef)) {
            throw new IllegalArgumentException("a call held again needs a new ref, not " + ref);
        }
        HeldCall call = HeldCall.of(ref, instance, fingerprint, clock.instant(), settings.requestTtl(), oldRef);
        AtomicFiles.writeString(requestFile(ref), call.toJson());
        held.put(fingerprint.sha256(), new Entry(call, nanoTime.getAsLong()));
        deleteRequestFile(oldRef);
        warnings.accept("the call held as ref " + oldRef + " is held again as ref " + ref + ": " + why);
        return new Held(ref, true, oldRef);
    }

    private Outcome holdNew(CallFingerprint fingerprint, String ref) throws IOException {
        requireRef(ref);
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

    private static String requireRef(String ref) {
        if (!REF.matcher(Objects.requireNonNull(ref, "ref")).matches()) {
            throw new IllegalArgumentException("a ref must be 12 lowercase hex digits: " + ref);
        }
        return ref;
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

    /** The decision for a ref. A file that cannot be opened is reported here. */
    private DecisionFile readDecision(String ref) {
        Path file = decisionFile(ref);
        String json;
        try {
            json = Files.readString(file);
        } catch (NoSuchFileException e) {
            return new NoDecision();
        } catch (CharacterCodingException e) {
            return new Invalid("not valid UTF-8"); // read, and it never will be valid
        } catch (IOException e) {
            warnings.accept("ignoring " + file + " for now: cannot read it (" + e.getClass().getSimpleName() + ")");
            return new Unopenable();
        }
        List<String> reasons = othersCanChange.reasons(file);
        if (!reasons.isEmpty()) {
            return new Changeable(String.join("; ", reasons));
        }
        try {
            return new Found(ApprovalDecision.parse(json, file.toString()));
        } catch (ApprovalFileException e) {
            return new Invalid(String.join("; ", e.problems()));
        }
    }

    private Path requestFile(String ref) {
        return requests.resolve(ref + ".json");
    }

    private Path decisionFile(String ref) {
        return decisions.resolve(ref + ".json");
    }
}
