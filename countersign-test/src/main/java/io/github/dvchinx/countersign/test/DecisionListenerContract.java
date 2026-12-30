package io.github.dvchinx.countersign.test;

import static io.github.dvchinx.countersign.test.TestReceipts.invocation;
import static io.github.dvchinx.countersign.test.TestReceipts.newChain;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.dvchinx.countersign.core.guard.ResultWithheldException;
import io.github.dvchinx.countersign.core.guard.ToolCallGuard;
import io.github.dvchinx.countersign.core.guard.Verdict;
import io.github.dvchinx.countersign.core.model.ApprovalDecision;
import io.github.dvchinx.countersign.core.model.ApprovalOutcome;
import io.github.dvchinx.countersign.core.model.Decision;
import io.github.dvchinx.countersign.core.model.DecisionEvent;
import io.github.dvchinx.countersign.core.model.EvaluationResult.Basis;
import io.github.dvchinx.countersign.core.model.JsonString;
import io.github.dvchinx.countersign.core.model.ObservedDecision;
import io.github.dvchinx.countersign.core.model.Receipt;
import io.github.dvchinx.countersign.core.model.Redaction;
import io.github.dvchinx.countersign.core.model.ToolInvocation;
import io.github.dvchinx.countersign.core.policy.EnforcementMode;
import io.github.dvchinx.countersign.core.policy.Policy;
import io.github.dvchinx.countersign.core.policy.PolicyEngine;
import io.github.dvchinx.countersign.core.receipt.ArgumentsHmac;
import io.github.dvchinx.countersign.core.receipt.ReceiptChain;
import io.github.dvchinx.countersign.core.redaction.RedactionRule;
import io.github.dvchinx.countersign.core.spi.ApprovalGateway;
import io.github.dvchinx.countersign.core.spi.AuditSink;
import io.github.dvchinx.countersign.core.spi.DecisionListener;
import io.github.dvchinx.countersign.core.spi.Redactor;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/**
 * The tests every {@link DecisionListener} must pass. Passing them is the bar for merging a new listener.
 *
 * <p>Extend this class in your listener's test suite and implement {@link #listener()}. The contract checks that the
 * listener handles every kind of event Countersign can send without throwing: each decision and basis, refused calls,
 * approval outcomes, receipts that could not be created or stored, redactions, observed decisions, optional fields
 * that are {@code null}, and withheld results. Countersign logs and ignores what a listener throws, so in production
 * such a bug shows only as missing metrics or alerts.
 *
 * <p>The events are not built by hand: each one is captured from a real {@link ToolCallGuard}, so a listener is never
 * asked to handle an event the core cannot produce. It is then passed to the listener directly, because the guard
 * would hide the exception.
 *
 * <p>How a listener records an event is its own business, so the contract does not check it. Test that in your own
 * suite, and if your listener ignores events in some situations (for example, with no active trace), set that
 * situation up in {@link #listener()}, or these tests pass without running your code.
 */
public abstract class DecisionListenerContract {

    private static final String TOOL = "payments.transfer";

    private static final Redactor UNCHANGED = value -> value;
    private static final Redactor BROKEN_REDACTOR = value -> {
        throw new IllegalStateException("redactor down");
    };
    private static final AuditSink STORED = receipt -> {};
    private static final AuditSink SINK_DOWN = receipt -> {
        throw new IllegalStateException("audit store down");
    };

    /** For subclasses. */
    protected DecisionListenerContract() {}

    /**
     * Returns the listener under test.
     *
     * @return the listener; it may be the same instance for every test
     */
    protected abstract DecisionListener listener();

    @Test
    void handlesACallAllowedByAPolicy() {
        DecisionEvent event = decide(guard(enforcing(policy("small-transfers", Decision.allow()))));

        assertDecision(event, Decision.Type.ALLOW, Basis.POLICY_MATCHED, "small-transfers", null, true);
        assertThat(event.observed()).isNull();
        assertThat(event.redactions()).isEmpty();
        assertThat(event.auditFailed()).isFalse();
        assertHandled(event);
    }

    @Test
    void handlesACallDeniedByAPolicy() {
        DecisionEvent event = decide(guard(enforcing(policy("no-transfers", Decision.deny("No transfers")))));

        assertDecision(event, Decision.Type.DENY, Basis.POLICY_MATCHED, "no-transfers", null, false);
        assertThat(event.receiptRecorded()).isTrue();
        assertHandled(event);
    }

    @Test
    void handlesACallAllowedByDefaultWithoutOptionalFields() {
        DecisionEvent event = decide(guard(defaultingTo(Decision.allow())), invocation(TOOL, null, null));

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, true);
        Receipt receipt = receiptOf(event);
        assertThat(receipt.principal()).isNull();
        assertThat(receipt.conversationId()).isNull();
        assertThat(receipt.approver()).isNull();
        assertThat(receipt.reason()).isNull();
        assertHandled(event);
    }

    @Test
    void handlesACallDeniedByDefault() {
        DecisionEvent event = decide(guard(defaultingTo(Decision.deny("No policy allows it"))));

        assertDecision(event, Decision.Type.DENY, Basis.DEFAULT_DECISION, null, null, false);
        assertHandled(event);
    }

    @Test
    void handlesACallThatNeedsApprovalByDefault() {
        DecisionEvent event = decide(guard(defaultingTo(Decision.requireApproval("Ask first"))));

        assertDecision(
                event,
                Decision.Type.REQUIRE_APPROVAL,
                Basis.DEFAULT_DECISION,
                null,
                ApprovalOutcome.UNAVAILABLE,
                false);
        assertHandled(event);
    }

    @Test
    void handlesACallDeniedBecauseAPolicyFailed() {
        DecisionEvent event = decide(guard(enforcing(brokenPolicy("broken-limit", EnforcementMode.ENFORCE))));

        assertDecision(event, Decision.Type.DENY, Basis.EVALUATION_FAILED, "broken-limit", null, false);
        assertHandled(event);
    }

    @Test
    void handlesACallDeniedBecauseItsArgumentsCouldNotBeRedacted() {
        DecisionEvent event = decide(guard(defaultingTo(Decision.allow()))
                .redaction(rule("broken-rule", BROKEN_REDACTOR, Redaction.Target.ARGS)));

        assertDecision(event, Decision.Type.DENY, Basis.EVALUATION_FAILED, "broken-rule", null, false);
        assertThat(event.redactions()).isEmpty();
        assertHandled(event);
    }

    @Test
    void handlesACallWhoseArgumentsCouldNotBeRead() {
        CapturingListener captured = new CapturingListener();
        guard(defaultingTo(Decision.allow()))
                .listener(captured)
                .build()
                .refuseInvalidArguments(
                        TOOL, "unreadable-call", null, null, Clock.systemUTC().instant());
        DecisionEvent event = captured.onlyEvent();

        assertDecision(event, Decision.Type.DENY, Basis.INVALID_ARGUMENTS, null, null, false);
        assertThat(event.evaluationTime()).isZero();
        assertHandled(event);
    }

    @Test
    void handlesAnApprovedCall() {
        DecisionEvent event = decide(needingApproval(answering(ApprovalDecision.approved("bob"))));

        assertApproval(event, ApprovalOutcome.APPROVED, true);
        assertThat(receiptOf(event).approver()).isEqualTo("bob");
        assertHandled(event);
    }

    @Test
    void handlesARejectedCall() {
        DecisionEvent event = decide(needingApproval(answering(ApprovalDecision.rejected("bob", null))));

        assertApproval(event, ApprovalOutcome.REJECTED, false);
        assertThat(receiptOf(event).approver()).isEqualTo("bob");
        assertHandled(event);
    }

    @Test
    void handlesACallNobodyApprovedInTime() {
        DecisionEvent event =
                decide(needingApproval(request -> new CompletableFuture<>()).approvalTimeout(Duration.ofMillis(1)));

        assertApproval(event, ApprovalOutcome.TIMED_OUT, false);
        assertThat(receiptOf(event).approver()).isNull();
        assertHandled(event);
    }

    @Test
    void handlesACallWithNoApproverAvailable() {
        DecisionEvent event = decide(needingApproval(null));

        assertApproval(event, ApprovalOutcome.UNAVAILABLE, false);
        assertThat(receiptOf(event).approver()).isNull();
        assertHandled(event);
    }

    @Test
    void handlesAnAllowedCallRefusedForWantOfAReceipt() {
        DecisionEvent event =
                decide(ToolCallGuard.builder(defaultingTo(Decision.allow()), chainThatCannotSign(), STORED));

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, false);
        assertThat(event.receipt()).isNull();
        assertThat(event.auditFailed()).isFalse();
        assertHandled(event);
    }

    @Test
    void handlesAnApprovedCallRefusedForWantOfAReceipt() {
        PolicyEngine engine = enforcing(policy("transfers-need-approval", Decision.requireApproval("Moves money")));
        DecisionEvent event = decide(ToolCallGuard.builder(engine, chainThatCannotSign(), STORED)
                .approvals(answering(ApprovalDecision.approved("bob"))));

        assertApproval(event, ApprovalOutcome.APPROVED, false);
        assertThat(event.receipt()).isNull();
        assertHandled(event);
    }

    @Test
    void handlesACallThatRunsThoughItsReceiptWasNotStored() {
        DecisionEvent event = decide(ToolCallGuard.builder(defaultingTo(Decision.allow()), newChain(), SINK_DOWN));

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, true);
        assertThat(event.receiptRecorded()).isTrue();
        assertThat(event.auditFailed()).isTrue();
        assertHandled(event);
    }

    @Test
    void handlesACallRefusedByStrictAuditing() {
        DecisionEvent event = decide(ToolCallGuard.builder(defaultingTo(Decision.allow()), newChain(), SINK_DOWN)
                .strictAudit(true));

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, false);
        assertThat(event.receiptRecorded()).isTrue();
        assertThat(event.auditFailed()).isTrue();
        assertHandled(event);
    }

    @Test
    void handlesACallAMonitoredPolicyWouldHaveSentForApproval() {
        DecisionEvent event = decide(
                guard(allowingUnless(monitored("transfers-need-approval", Decision.requireApproval("Moves money")))));

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, true);
        assertThat(event.observed())
                .isEqualTo(new ObservedDecision(
                        Decision.Type.REQUIRE_APPROVAL,
                        Basis.POLICY_MATCHED,
                        "transfers-need-approval",
                        "Moves money"));
        assertHandled(event);
    }

    @Test
    void handlesACallAMonitoredPolicyFailedOn() {
        DecisionEvent event = decide(guard(allowingUnless(brokenPolicy("broken-limit", EnforcementMode.MONITOR))));

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, true);
        assertObserved(event, Decision.Type.DENY, Basis.EVALUATION_FAILED, "broken-limit");
        assertHandled(event);
    }

    @Test
    void handlesACallTheMonitoredDefaultWouldHaveDenied() {
        DecisionEvent event = decide(guard(
                new PolicyEngine(List.of(), List.of(), Decision.deny("No policy allows it"), EnforcementMode.MONITOR)));

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, true);
        assertObserved(event, Decision.Type.DENY, Basis.DEFAULT_DECISION, null);
        assertHandled(event);
    }

    @Test
    void handlesARefusedCallAMonitoredPolicyWouldHaveAllowed() {
        DecisionEvent event = decide(guard(enforcing(monitored("small-transfers", Decision.allow()))));

        assertDecision(event, Decision.Type.DENY, Basis.DEFAULT_DECISION, null, null, false);
        assertThat(event.observed())
                .isEqualTo(new ObservedDecision(Decision.Type.ALLOW, Basis.POLICY_MATCHED, "small-transfers", null));
        assertHandled(event);
    }

    @Test
    void handlesACallWithRedactions() {
        DecisionEvent event = decide(guard(defaultingTo(Decision.allow()))
                .redaction(rule("no-cards", UNCHANGED, Redaction.Target.ARGS))
                .redaction(rule("no-contact", UNCHANGED, Redaction.Target.RESULT))
                .redaction(rule("no-ibans", UNCHANGED, Redaction.Target.ARGS, Redaction.Target.RESULT)));

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, true);
        assertThat(event.redactions())
                .containsExactly(
                        new Redaction("no-cards", Set.of(Redaction.Target.ARGS)),
                        new Redaction("no-contact", Set.of(Redaction.Target.RESULT)),
                        new Redaction("no-ibans", Set.of(Redaction.Target.ARGS, Redaction.Target.RESULT)));
        assertHandled(event);
    }

    @Test
    void handlesAnApprovedCallWithRedactions() {
        DecisionEvent event = decide(needingApproval(answering(ApprovalDecision.approved("bob")))
                .redaction(rule("no-cards", UNCHANGED, Redaction.Target.ARGS)));

        assertApproval(event, ApprovalOutcome.APPROVED, true);
        assertThat(event.redactions()).containsExactly(new Redaction("no-cards", Set.of(Redaction.Target.ARGS)));
        assertHandled(event);
    }

    @Test
    void handlesAWithheldResult() {
        CapturingListener captured = new CapturingListener();
        Verdict verdict = guard(defaultingTo(Decision.allow()))
                .redaction(rule("broken-rule", BROKEN_REDACTOR, Redaction.Target.RESULT))
                .listener(captured)
                .build()
                .check(invocation(TOOL, "alice", "c1"));
        assertThat(verdict).isInstanceOf(Verdict.Proceed.class);
        assertThatThrownBy(() -> ((Verdict.Proceed) verdict).resultRedaction().apply(JsonString.of("done")))
                .isInstanceOf(ResultWithheldException.class);
        DecisionEvent event = captured.onlyEvent();
        assertThat(captured.withheld)
                .as("withheld results reported by the guard")
                .hasSize(1);
        Withheld withheld = captured.withheld.getFirst();

        assertDecision(event, Decision.Type.ALLOW, Basis.DEFAULT_DECISION, null, null, true);
        assertThat(withheld).isEqualTo(new Withheld(receiptOf(event), "broken-rule"));
        // The same listener hears about the decision first, then about the result.
        DecisionListener listener = listener();
        assertHandled(listener, event);
        assertThatCode(() -> listener.onResultWithheld(withheld.receipt(), withheld.ruleId()))
                .as("onResultWithheld for %s", withheld)
                .doesNotThrowAnyException();
    }

    private void assertHandled(DecisionEvent event) {
        assertHandled(listener(), event);
    }

    private static void assertHandled(DecisionListener listener, DecisionEvent event) {
        assertThatCode(() -> listener.onDecision(event))
                .as("onDecision for %s", event)
                .doesNotThrowAnyException();
    }

    private static void assertDecision(
            DecisionEvent event,
            Decision.Type decision,
            Basis basis,
            @Nullable String policyId,
            @Nullable ApprovalOutcome approval,
            boolean proceeds) {
        assertThat(event.tool()).isEqualTo(TOOL);
        assertThat(event.decision()).isEqualTo(decision);
        assertThat(event.basis()).isEqualTo(basis);
        assertThat(event.policyId()).isEqualTo(policyId);
        assertThat(event.approval()).isEqualTo(approval);
        assertThat(event.proceeds()).isEqualTo(proceeds);
    }

    private static void assertApproval(DecisionEvent event, ApprovalOutcome outcome, boolean proceeds) {
        assertDecision(
                event,
                Decision.Type.REQUIRE_APPROVAL,
                Basis.POLICY_MATCHED,
                "transfers-need-approval",
                outcome,
                proceeds);
    }

    private static void assertObserved(
            DecisionEvent event, Decision.Type decision, Basis basis, @Nullable String policyId) {
        ObservedDecision observed = event.observed();
        assertThat(observed).isNotNull();
        assertThat(observed.decision()).isEqualTo(decision);
        assertThat(observed.basis()).isEqualTo(basis);
        assertThat(observed.policyId()).isEqualTo(policyId);
    }

    private static Receipt receiptOf(DecisionEvent event) {
        Receipt receipt = event.receipt();
        assertThat(receipt).isNotNull();
        return receipt;
    }

    private static DecisionEvent decide(ToolCallGuard.Builder guard) {
        return decide(guard, invocation(TOOL, "alice", "c1"));
    }

    private static DecisionEvent decide(ToolCallGuard.Builder guard, ToolInvocation call) {
        CapturingListener captured = new CapturingListener();
        guard.listener(captured).build().check(call);
        return captured.onlyEvent();
    }

    private static ToolCallGuard.Builder guard(PolicyEngine engine) {
        return ToolCallGuard.builder(engine, newChain(), STORED);
    }

    private static ToolCallGuard.Builder needingApproval(@Nullable ApprovalGateway approvals) {
        return guard(enforcing(policy("transfers-need-approval", Decision.requireApproval("Moves money"))))
                .approvals(approvals);
    }

    private static ApprovalGateway answering(ApprovalDecision answer) {
        return request -> CompletableFuture.completedFuture(answer);
    }

    private static PolicyEngine enforcing(Policy policy) {
        return new PolicyEngine(List.of(policy), Decision.deny("No policy allows it"));
    }

    private static PolicyEngine allowingUnless(Policy policy) {
        return new PolicyEngine(List.of(policy), Decision.allow());
    }

    private static PolicyEngine defaultingTo(Decision decision) {
        return new PolicyEngine(List.of(), decision);
    }

    private static Policy policy(String id, Decision decision) {
        return Policy.builder(id).tools(TOOL).decision(decision).build();
    }

    private static Policy monitored(String id, Decision decision) {
        return Policy.builder(id)
                .tools(TOOL)
                .decision(decision)
                .mode(EnforcementMode.MONITOR)
                .build();
    }

    private static Policy brokenPolicy(String id, EnforcementMode mode) {
        return Policy.builder(id)
                .tools(TOOL)
                .when(call -> {
                    throw new IllegalStateException("condition failed");
                })
                .decision(Decision.allow())
                .mode(mode)
                .build();
    }

    private static RedactionRule rule(String id, Redactor redactor, Redaction.Target... targets) {
        RedactionRule.Builder rule = RedactionRule.builder(id).tools(TOOL).redactors(redactor);
        for (Redaction.Target target : targets) {
            rule.target(target);
        }
        return rule.build();
    }

    private static ReceiptChain chainThatCannotSign() {
        return ReceiptChain.start(
                "unsigned",
                hash -> {
                    throw new IllegalStateException("signer down");
                },
                new ArgumentsHmac(new byte[ArgumentsHmac.MIN_KEY_BYTES]),
                Clock.systemUTC());
    }

    /** What the guard passes to {@link DecisionListener#onResultWithheld}. */
    private record Withheld(Receipt receipt, String ruleId) {}

    /** Keeps what the guard reports, so it can be checked and then passed to the listener under test. */
    private static final class CapturingListener implements DecisionListener {

        private final List<DecisionEvent> events = new ArrayList<>();
        private final List<Withheld> withheld = new ArrayList<>();

        @Override
        public void onDecision(DecisionEvent event) {
            events.add(event);
        }

        @Override
        public void onResultWithheld(Receipt receipt, String ruleId) {
            withheld.add(new Withheld(receipt, ruleId));
        }

        DecisionEvent onlyEvent() {
            assertThat(events).as("events reported by the guard").hasSize(1);
            return events.getFirst();
        }
    }
}
