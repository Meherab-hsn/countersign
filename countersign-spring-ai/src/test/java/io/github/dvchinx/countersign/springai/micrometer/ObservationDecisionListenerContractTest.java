package io.github.dvchinx.countersign.springai.micrometer;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.dvchinx.countersign.core.model.Decision;
import io.github.dvchinx.countersign.core.model.DecisionEvent;
import io.github.dvchinx.countersign.core.model.ObservedDecision;
import io.github.dvchinx.countersign.core.model.Receipt;
import io.github.dvchinx.countersign.core.spi.DecisionListener;
import io.github.dvchinx.countersign.test.DecisionListenerContract;
import io.micrometer.common.KeyValue;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.springframework.ai.tool.definition.ToolDefinition;
import org.springframework.ai.tool.observation.ToolCallingObservationContext;

/**
 * Runs the contract inside the observation the listener needs.
 *
 * <p>{@link ObservationDecisionListener} returns at once unless the current observation is Spring AI's call of the
 * event's own tool. Handed to the contract as it is, it would pass every test without running the code that reads the
 * event. {@link InToolCallObservation} opens that observation around each event, as Spring AI's
 * {@code ToolCallingManager} does, and keeps its context so the key values can be checked.
 */
class ObservationDecisionListenerContractTest extends DecisionListenerContract {

    private final ObservationRegistry registry = ObservationRegistry.create();
    private final List<Recorded> recorded = new ArrayList<>();

    ObservationDecisionListenerContractTest() {
        // Without a handler the registry is a no-op and never has a current observation.
        registry.observationConfig().observationHandler(context -> true);
    }

    @Override
    protected DecisionListener listener() {
        return new InToolCallObservation(new ObservationDecisionListener(registry));
    }

    @AfterEach
    void addedTheDecisionToTheToolCallObservation() {
        assertThat(recorded).hasSize(1);
        Recorded call = recorded.getFirst();
        Map<String, String> added = call.context().getHighCardinalityKeyValues().stream()
                .collect(Collectors.toMap(KeyValue::getKey, KeyValue::getValue));

        assertThat(added).isEqualTo(expectedKeyValues(call.event()));
        assertThat(call.context().getLowCardinalityKeyValues()).isEmpty();
    }

    private static Map<String, String> expectedKeyValues(DecisionEvent event) {
        Map<String, String> expected = new HashMap<>();
        expected.put("countersign.decision", written(event.decision()));
        expected.put("countersign.outcome", event.proceeds() ? "proceed" : "refuse");
        expected.put("countersign.policy", event.policyId() == null ? "none" : event.policyId());
        Receipt receipt = event.receipt();
        expected.put("countersign.receipt", receipt == null ? "none" : receipt.streamId() + "#" + receipt.sequence());
        ObservedDecision observed = event.observed();
        if (observed != null) {
            expected.put("countersign.observed.decision", written(observed.decision()));
            expected.put("countersign.observed.policy", observed.policyId() == null ? "none" : observed.policyId());
        }
        return expected;
    }

    /** Spelled out rather than derived from the enum, so the test does not repeat the listener's own conversion. */
    private static String written(Decision.Type decision) {
        return switch (decision) {
            case ALLOW -> "allow";
            case DENY -> "deny";
            case REQUIRE_APPROVAL -> "require-approval";
        };
    }

    private record Recorded(DecisionEvent event, Observation.Context context) {}

    /** Calls the listener inside a {@code spring.ai.tool} observation of the event's tool. */
    private final class InToolCallObservation implements DecisionListener {

        private final DecisionListener delegate;

        InToolCallObservation(DecisionListener delegate) {
            this.delegate = delegate;
        }

        @Override
        public void onDecision(DecisionEvent event) {
            ToolCallingObservationContext context = ToolCallingObservationContext.builder()
                    .toolDefinition(ToolDefinition.builder()
                            .name(event.tool())
                            .description("The tool the event is about")
                            .inputSchema("{}")
                            .build())
                    .toolCallArguments("{}")
                    .build();
            recorded.add(new Recorded(event, context));
            Observation.createNotStarted("spring.ai.tool", () -> context, registry)
                    .observe(() -> delegate.onDecision(event));
        }

        @Override
        public void onResultWithheld(Receipt receipt, String ruleId) {
            delegate.onResultWithheld(receipt, ruleId);
        }
    }
}
