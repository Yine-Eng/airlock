package io.github.yineeng.airlock.core.approval;

import io.github.yineeng.airlock.core.io.AtomicFiles;
import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/**
 * The person's side of an approvals folder, used by {@code airlock pending}, {@code approve} and
 * {@code reject}: it lists the calls waiting for a decision and writes decisions. airlock's side is
 * {@link ApprovalDesk}.
 *
 * <p>Nothing here decides whether a call goes through; the desk checks every decision again when
 * the agent retries. The checks here are so a person is not told a decision was recorded when it
 * could never count: for an expired call, an edited request file, or a call already decided.
 */
public final class ApprovalFolder {

    private final Path requests;
    private final Path decisions;
    private final Clock clock;

    public ApprovalFolder(Path folder, Clock clock) {
        this.requests = ApprovalDesk.requestsIn(folder);
        this.decisions = ApprovalDesk.decisionsIn(folder);
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * What {@link #pending()} found.
     *
     * @param waiting the calls waiting for a decision, oldest first
     * @param problems one message for each request file that could not be read; those calls are
     *     not listed
     */
    public record Listing(List<HeldCall> waiting, List<String> problems) {
    }

    /**
     * The calls waiting for a decision: held, not expired, not yet decided. Calls held by every
     * airlock process that uses this folder are listed, each with its process id.
     *
     * @throws Refusal if there is no approvals folder
     */
    public Listing pending() throws IOException {
        requireFolder();
        Instant now = clock.instant();
        List<HeldCall> waiting = new ArrayList<>();
        List<String> problems = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(requests, "*.json")) {
            for (Path file : files) {
                String name = file.getFileName().toString();
                String ref = name.substring(0, name.length() - ".json".length());
                if (!ApprovalJson.REF.matcher(ref).matches()) {
                    continue; // not a request file
                }
                HeldCall call;
                try {
                    call = read(file, ref);
                } catch (Refusal | IOException e) {
                    problems.add(e.getMessage());
                    continue;
                }
                if (call.expiresAt().isAfter(now) && !Files.exists(decisionFile(ref))) {
                    waiting.add(call);
                }
            }
        }
        waiting.sort(Comparator.comparing(HeldCall::requestedAt).thenComparing(HeldCall::ref));
        return new Listing(List.copyOf(waiting), List.copyOf(problems));
    }

    /**
     * The call waiting under a reference, checked so that a decision on it can count.
     *
     * @throws IllegalArgumentException if the text is not a reference; no file is touched
     * @throws Refusal if no call is waiting under it, its file was edited, it expired, or it
     *     already has a decision
     */
    public HeldCall waiting(String ref) throws IOException {
        requireRef(ref);
        requireFolder();
        Path file = requestFile(ref);
        if (!Files.exists(file)) {
            throw new Refusal("no call is waiting under reference " + ref
                    + ": it may have been used or have expired, or be in another approvals folder");
        }
        HeldCall call = read(file, ref);
        if (!call.expiresAt().isAfter(clock.instant())) {
            throw new Refusal("the call " + ref + " expired at " + call.expiresAt() + "; airlock no longer holds it");
        }
        if (Files.exists(decisionFile(ref))) {
            throw new Refusal("the call " + ref + " already has a decision: " + describe(decisionFile(ref)));
        }
        return call;
    }

    /**
     * Records a person's decision on a call from {@link #waiting}. The decision is tied to the
     * call as it was shown, by a fingerprint computed again from it; an existing decision is never
     * replaced.
     *
     * @param decidedBy who decided: 1 to 128 printable characters
     * @throws IllegalArgumentException if {@code decidedBy} is not a valid name; nothing is written
     * @throws Refusal if the call already has a decision
     */
    public ApprovalDecision decide(HeldCall call, ApprovalDecision.Verdict verdict, String decidedBy)
            throws IOException {
        requireName(decidedBy);
        ApprovalDecision decision = ApprovalDecision.on(call, verdict, decidedBy, clock.instant());
        try {
            AtomicFiles.writeNewString(decisionFile(call.ref()), decision.toJson());
        } catch (FileAlreadyExistsException e) {
            throw new Refusal("the call " + call.ref() + " already has a decision: " + describe(decisionFile(call.ref())));
        }
        return decision;
    }

    /**
     * Checks a name for who decided: 1 to 128 printable characters, without line breaks.
     *
     * @throws IllegalArgumentException if it is not one
     */
    public static String requireName(String decidedBy) {
        if (decidedBy == null || !ApprovalDecision.NAME.matcher(decidedBy).matches()) {
            throw new IllegalArgumentException("a decision's name must be 1 to 128 printable characters: '"
                    + decidedBy + "'");
        }
        return decidedBy;
    }

    /** Where a call's decision is written. */
    public Path decisionFile(String ref) {
        return decisions.resolve(requireRef(ref) + ".json");
    }

    private Path requestFile(String ref) {
        return requests.resolve(ref + ".json");
    }

    private HeldCall read(Path file, String ref) throws IOException {
        HeldCall call;
        try {
            call = HeldCall.parse(Files.readString(file), file.toString());
        } catch (ApprovalFileException e) {
            throw new Refusal(e.getMessage());
        } catch (NoSuchFileException e) {
            throw new Refusal("no call is waiting under reference " + ref + ": it was just used or expired");
        }
        if (!call.ref().equals(ref)) {
            throw new Refusal("cannot read held call " + file + ": it names ref " + call.ref());
        }
        return call;
    }

    /** A decision file as a person would describe it, e.g. "approve by sampson". */
    private static String describe(Path decisionFile) {
        try {
            ApprovalDecision d = ApprovalDecision.parse(Files.readString(decisionFile), decisionFile.toString());
            return d.verdict().text() + " by " + d.decidedBy() + " at " + d.decidedAt();
        } catch (IOException | ApprovalFileException e) {
            return decisionFile + " exists but cannot be read";
        }
    }

    private void requireFolder() {
        if (!Files.isDirectory(requests) || !Files.isDirectory(decisions)) {
            throw new Refusal("there is no approvals folder at " + requests.getParent()
                    + ": airlock creates it when it serves with this config");
        }
    }

    private static String requireRef(String ref) {
        if (ref == null || !ApprovalJson.REF.matcher(ref).matches()) {
            throw new IllegalArgumentException("a reference is 12 lowercase hex digits, such as 3f9c2a71b04e: '"
                    + ref + "'");
        }
        return ref;
    }

    /** A decision that cannot be recorded, or a call that cannot be found; the message says why. */
    public static final class Refusal extends RuntimeException {

        private static final long serialVersionUID = 1L;

        public Refusal(String message) {
            super(message);
        }
    }
}
