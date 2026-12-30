package io.github.dvchinx.countersign.springai.micrometer;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.dvchinx.countersign.core.spi.DecisionListener;
import io.github.dvchinx.countersign.test.DecisionListenerContract;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;

class MicrometerDecisionListenerContractTest extends DecisionListenerContract {

    private final SimpleMeterRegistry meters = new SimpleMeterRegistry();

    @Override
    protected DecisionListener listener() {
        return new MicrometerDecisionListener(meters);
    }

    @AfterEach
    void countedTheDecision() {
        assertThat(meters.get(MicrometerDecisionListener.DECISIONS).counter().count())
                .isEqualTo(1);
    }
}
