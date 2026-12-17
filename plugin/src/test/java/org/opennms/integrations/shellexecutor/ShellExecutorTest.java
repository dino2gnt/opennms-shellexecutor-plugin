/*******************************************************************************
 * This file is part of OpenNMS(R).
 *
 * Copyright (C) 2020 The OpenNMS Group, Inc.
 * OpenNMS(R) is Copyright (C) 1999-2020 The OpenNMS Group, Inc.
 *
 * OpenNMS(R) is a registered trademark of The OpenNMS Group, Inc.
 *
 * OpenNMS(R) is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License,
 * or (at your option) any later version.
 *
 * OpenNMS(R) is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with OpenNMS(R).  If not, see:
 *      http://www.gnu.org/licenses/
 *
 * For more information contact:
 *     OpenNMS(R) Licensing <license@opennms.org>
 *     http://www.opennms.org/
 *     http://www.opennms.com/
 *******************************************************************************/

package org.opennms.integrations.shellexecutor;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasEntry;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.not;
import static org.opennms.integrations.shellexecutor.TestSupport.await;
import static org.opennms.integrations.shellexecutor.TestSupport.threads;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.opennms.integration.api.v1.config.events.AlarmType;
import org.opennms.integration.api.v1.model.Alarm;
import org.opennms.integration.api.v1.model.Severity;
import org.opennms.integration.api.v1.model.immutables.ImmutableAlarm;
import org.opennms.integration.api.v1.model.immutables.ImmutableDatabaseEvent;
import org.opennms.integration.api.v1.model.immutables.ImmutableEventParameter;
import org.opennms.integration.api.v1.model.immutables.ImmutableIpInterface;
import org.opennms.integration.api.v1.model.immutables.ImmutableNode;

public class ShellExecutorTest {

    private static final String REDUCTION_KEY = "uei.opennms.org/nodes/nodeDown::1";
    private static final ShellExecPluginConfig PLUGIN_CONFIG =
            new ShellExecPluginConfig("OpenNMS", "http://localhost:8980/opennms/alarm/detail.htm?id=%d");

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    // A pid of its own for each test, so that the threads of other tests do not count
    private final String pid = "test-" + UUID.randomUUID();
    private final TestSupport.RecordingEventForwarder eventForwarder = new TestSupport.RecordingEventForwarder();
    private TestSupport.Scripts scripts;
    private String command;
    private ShellExecutor executor;

    @Before
    public void setUp() throws Exception {
        scripts = new TestSupport.Scripts(folder.getRoot());
        command = scripts.create("record.sh");
    }

    @After
    public void tearDown() {
        if (executor != null) {
            executor.close();
        }
    }

    @Test
    public void executesForDeleteWhenFilterFailsOnClear() throws Exception {
        // The clear carries no event parameters, so this filter fails to evaluate on it
        executor = executor("alarm.lastEvent.parameters[0].value == \"timeout\"");

        executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
        awaitExecutions(1);

        executor.handleNewOrUpdatedAlarm(alarm(Severity.CLEARED, false));
        executor.handleDeletedAlarm(1, REDUCTION_KEY);

        assertThat(scripts.actions(), contains("TRIGGER", "DELETED"));
    }

    @Test
    public void skipsDeleteForFilteredAlarm() throws Exception {
        executor = executor("alarm.severity.id >= 7");

        executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
        executor.handleDeletedAlarm(1, REDUCTION_KEY);
        Thread.sleep(500);

        assertThat(scripts.lines(), empty());
    }

    @Test
    public void executesForAlarmWithoutNode() throws Exception {
        executor = executor("alarm.severity.id >= 6");

        executor.handleNewOrUpdatedAlarm(ImmutableAlarm.newBuilder()
                .setId(5)
                .setReductionKey("uei.opennms.org/bsm/serviceProblem:5")
                .setSeverity(Severity.CRITICAL)
                .setType(AlarmType.PROBLEM)
                .setLogMessage("Business service problem")
                .build());
        awaitExecutions(1);

        assertThat(scripts.lines(), contains("TRIGGER|uei.opennms.org/bsm/serviceProblem:5|OpenNMS|"
                + "http://localhost:8980/opennms/alarm/detail.htm?id=5|record.sh"));
        assertThat(eventForwarder.ueis(), contains("uei.opennms.org/shellexecutor/executionSuccessful"));
    }

    @Test
    public void buildsPayloadForAlarmWithoutNode() {
        Map<String, String> payload = ShellExecutor.doPayload(ImmutableAlarm.newBuilder()
                .setId(5)
                .setReductionKey("uei.opennms.org/bsm/serviceProblem:5")
                .setSeverity(Severity.CRITICAL)
                .setType(AlarmType.PROBLEM)
                .setLastEvent(ImmutableDatabaseEvent.newBuilder()
                        .setUei("uei.opennms.org/bsm/serviceProblem")
                        .addParameter(ImmutableEventParameter.newBuilder()
                                .setName("businessServiceName")
                                .setValue("Networks-AUS")
                                .build())
                        .build())
                .build());

        assertThat(payload, hasEntry("action", "TRIGGER"));
        assertThat(payload, hasEntry("source", "unknown"));
        assertThat(payload, hasEntry("businessServiceName", "Networks-AUS"));
        assertThat(payload, not(hasKey("logmessage")));
    }

    @Test
    public void buildsPayloadForNodeWithoutIpInterfacesAndAssets() {
        Map<String, String> payload = ShellExecutor.doPayload(ImmutableAlarm.newBuilder()
                .setId(2)
                .setReductionKey("uei.opennms.org/nodes/nodeDown::2")
                .setSeverity(Severity.MAJOR)
                .setType(AlarmType.PROBLEM)
                .setLogMessage("Node is down")
                .setNode(ImmutableNode.newBuilder()
                        .setId(2)
                        .setForeignSource("Requisition-A")
                        .setForeignId("2")
                        .setLabel("node2")
                        .setLocation("Default")
                        .build())
                .build());

        assertThat(payload, hasEntry("nodeLabel", "node2"));
        assertThat(payload, hasEntry("nodeId", "2"));
        assertThat(payload, not(hasKey("node_ipAddress")));
        assertThat(payload, not(hasKey("nodeAsset")));
    }

    /** The alarm updates again before it clears, so an update is in the queue when the clear arrives. */
    @Test
    public void resolvesATriggeredAlarmWithAnUpdateInHoldDown() throws Exception {
        for (String end : new String[] {"clear", "delete"}) {
            scripts.clear();
            executor = executor("true", Duration.ofMillis(400));
            triggerWithAnUpdateInHoldDown();

            if (end.equals("clear")) {
                executor.handleNewOrUpdatedAlarm(alarm(Severity.CLEARED, true));
            } else {
                executor.handleDeletedAlarm(1, REDUCTION_KEY);
            }
            Thread.sleep(700);

            assertThat(end, scripts.actions(), contains("TRIGGER", end.equals("clear") ? "RESOLVE" : "DELETED"));
            executor.close();
        }
    }

    @Test
    public void acknowledgesATriggeredAlarmWithAnUpdateInHoldDown() throws Exception {
        executor = executor("true", Duration.ofMillis(400));
        triggerWithAnUpdateInHoldDown();

        executor.handleNewOrUpdatedAlarm(ImmutableAlarm.newBuilderFrom(alarm(Severity.MAJOR, true)).setAcknowledged(true).build());
        Thread.sleep(700);

        assertThat(scripts.actions(), contains("TRIGGER", "ACKNOWLEDGE"));
    }

    @Test
    public void executesNothingWhenTheAlarmClearsInTheFirstHoldDown() throws Exception {
        executor = executor("true", Duration.ofMillis(400));

        // The second outage is after a resolve, so it is a new problem
        for (int outage = 0; outage < 2; outage++) {
            executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
            executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
            executor.handleNewOrUpdatedAlarm(alarm(Severity.CLEARED, true));
        }
        Thread.sleep(700);

        assertThat(scripts.lines(), empty());
    }

    @Test
    public void continuesAfterACommandFailsToStart() throws Exception {
        executor = new ShellExecutor(eventForwarder, PLUGIN_CONFIG,
                new ShellExecServiceConfig(pid, folder.getRoot() + "/no-such-script.sh", 5, "true", Duration.ZERO), folder.getRoot());

        executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
        await(() -> !eventForwarder.events.isEmpty());
        assertThat(eventForwarder.ueis(), contains("uei.opennms.org/shellexecutor/executionFailed"));

        executor.reconfigure(PLUGIN_CONFIG, new ShellExecServiceConfig(pid, command, 5, "true", Duration.ZERO));
        executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
        awaitExecutions(1);
        assertThat(scripts.actions(), contains("TRIGGER"));
        assertThat(threads(pid), equalTo(1L));
    }

    @Test
    public void closeStopsTheThreadWhileACommandRuns() throws Exception {
        executor = new ShellExecutor(eventForwarder, PLUGIN_CONFIG,
                new ShellExecServiceConfig(pid, scripts.createSlow("slow.sh"), 60, "true", Duration.ZERO), folder.getRoot());
        executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
        awaitExecutions(1);

        executor.close();

        await(() -> threads(pid) == 0);
        assertThat(eventForwarder.events, empty());
    }

    private void triggerWithAnUpdateInHoldDown() throws Exception {
        executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
        Thread.sleep(200);
        executor.handleNewOrUpdatedAlarm(alarm(Severity.MAJOR, true));
        awaitExecutions(1);
        assertThat(scripts.actions(), contains("TRIGGER"));
    }

    private ShellExecutor executor(String jexlFilter) {
        return executor(jexlFilter, Duration.ZERO);
    }

    private ShellExecutor executor(String jexlFilter, Duration holdDownDelay) {
        return new ShellExecutor(eventForwarder, PLUGIN_CONFIG,
                new ShellExecServiceConfig(pid, command, 5, jexlFilter, holdDownDelay), folder.getRoot());
    }

    private void awaitExecutions(int count) throws Exception {
        await(() -> scripts.lines().size() >= count);
    }

    private static Alarm alarm(Severity severity, boolean withParameter) throws UnknownHostException {
        ImmutableDatabaseEvent.Builder lastEvent = ImmutableDatabaseEvent.newBuilder()
                .setUei("uei.opennms.org/nodes/nodeDown");
        if (withParameter) {
            lastEvent.addParameter(ImmutableEventParameter.newBuilder()
                    .setName("reason")
                    .setValue("timeout")
                    .build());
        }
        return ImmutableAlarm.newBuilder()
                .setId(1)
                .setReductionKey(REDUCTION_KEY)
                .setSeverity(severity)
                .setType(AlarmType.PROBLEM)
                .setLogMessage("Node is down")
                .setNode(ImmutableNode.newBuilder()
                        .setId(1)
                        .setForeignSource("Requisition-A")
                        .setForeignId("1")
                        .setLabel("node1")
                        .setLocation("Default")
                        .addIpInterface(ImmutableIpInterface.newBuilder()
                                .setIpAddress(InetAddress.getByName("10.0.0.1"))
                                .build())
                        .build())
                .setLastEvent(lastEvent.build())
                .build();
    }
}
