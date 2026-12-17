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
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasSize;
import static org.opennms.integrations.shellexecutor.TestSupport.await;

import java.lang.reflect.Proxy;
import java.util.Dictionary;
import java.util.Hashtable;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.opennms.integration.api.v1.alarms.AlarmLifecycleListener;
import org.opennms.integration.api.v1.config.events.AlarmType;
import org.opennms.integration.api.v1.model.Alarm;
import org.opennms.integration.api.v1.model.Severity;
import org.opennms.integration.api.v1.model.immutables.ImmutableAlarm;

public class ShellExecServiceManagerTest {

    private static final String MATCH_ALL = "true";

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    // A pid of its own for each test, so that the threads of other tests do not count
    private final String pid = "test-" + UUID.randomUUID();
    private final List<AlarmLifecycleListener> listeners = new CopyOnWriteArrayList<>();
    private final AtomicBoolean failRegistration = new AtomicBoolean();
    private final TestSupport.RecordingEventForwarder eventForwarder = new TestSupport.RecordingEventForwarder();
    private TestSupport.Scripts scripts;
    private String oldCommand;
    private String newCommand;
    private ShellExecServiceManager manager;

    @Before
    public void setUp() throws Exception {
        scripts = new TestSupport.Scripts(folder.getRoot());
        oldCommand = scripts.create("old.sh");
        newCommand = scripts.create("new.sh");
        manager = new ShellExecServiceManager(TestSupport.bundleContext(listeners, failRegistration::get), eventForwarder, folder.getRoot());
    }

    @After
    public void tearDown() {
        manager.destroy();
    }

    @Test
    public void keepsOneThreadAfterManyChanges() throws Exception {
        for (int i = 0; i < 10; i++) {
            manager.updated(pid, service(i % 2 == 0 ? oldCommand : newCommand, MATCH_ALL, "PT1H"));
        }

        assertThat(threads(), equalTo(1L));
        assertThat(listeners, hasSize(1));
    }

    @Test
    public void stopsTheThreadOnDelete() throws Exception {
        manager.updated(pid, service(oldCommand, MATCH_ALL, "PT0.5S"));
        listeners.get(0).handleNewOrUpdatedAlarm(alarm(1));

        manager.deleted(pid);

        assertThat(listeners, empty());
        await(() -> threads() == 0);
        // The alarm in the hold-down queue is gone
        Thread.sleep(800);
        assertThat(scripts.lines(), empty());
    }

    @Test
    public void stopsAllThreadsOnDestroy() throws Exception {
        manager.updated(pid, service(oldCommand, MATCH_ALL, "PT1H"));

        manager.destroy();

        assertThat(listeners, empty());
        await(() -> threads() == 0);
    }

    @Test
    public void invalidConfigurationLeavesNoThread() throws Exception {
        manager.updated(pid, service(oldCommand, "alarm.severity == ==", null));
        assertThat(listeners, empty());
        assertThat(threads(), equalTo(0L));
    }

    @Test
    public void invalidChangeKeepsThePreviousServiceConfiguration() throws Exception {
        manager.updated(pid, service(oldCommand, MATCH_ALL, "PT0.5S"));
        listeners.get(0).handleNewOrUpdatedAlarm(alarm(1));

        Dictionary<String, String> invalidTimeout = service(newCommand, MATCH_ALL, null);
        invalidTimeout.put("commandTimeout", "five");
        for (Dictionary<String, String> invalid : List.of(
                service(newCommand, "alarm.severity == ==", null),
                service(newCommand, MATCH_ALL, "5 minutes"),
                service(null, MATCH_ALL, null),
                invalidTimeout)) {
            manager.updated(pid, invalid);
            assertThat(listeners, hasSize(1));
            assertThat(threads(), equalTo(1L));
        }

        // The command is still executed for the alarm in hold-down, and for its delete
        await(() -> scripts.lines().size() == 1);
        listeners.get(0).handleDeletedAlarm(1, key(1));
        assertThat(scripts.actions(), contains("TRIGGER", "DELETED"));
        assertThat(scripts.column(4), everyItem(equalTo("old.sh")));
    }

    @Test
    public void invalidUrlPatternKeepsThePreviousGlobalConfiguration() throws Exception {
        manager.updated(global("First", "https://onms.example.com/%d"));
        manager.updated(pid, service(oldCommand, MATCH_ALL, "PT0.5S"));
        listeners.get(0).handleNewOrUpdatedAlarm(alarm(1));

        manager.updated(global("Second", "https://onms.example.com/a%2Fb/%d"));
        await(() -> !scripts.lines().isEmpty());

        assertThat(scripts.lines(), contains("TRIGGER|" + key(1) + "|First|https://onms.example.com/1|old.sh"));
        assertThat(eventForwarder.ueis(), everyItem(endsWith("/executionSuccessful")));
    }

    @Test
    public void appliesTheNewConfigurationToTheHoldDownQueue() throws Exception {
        manager.updated(pid, service(oldCommand, MATCH_ALL, "PT1S"));
        AlarmLifecycleListener listener = listeners.get(0);
        listener.handleNewOrUpdatedAlarm(alarm(1));
        listener.handleNewOrUpdatedAlarm(alarm(2));
        listener.handleNewOrUpdatedAlarm(alarm(3));

        // The longer delay applies to new alarms only
        manager.updated(pid, service(newCommand, "alarm.id != 2", "PT1H"));
        manager.updated(global("New client", "https://onms.example.com/%d"));
        assertThat(scripts.lines(), empty());

        // Alarm 3 clears in the hold-down time, so no command is executed for it
        listeners.get(0).handleDeletedAlarm(3, key(3));
        await(() -> !scripts.lines().isEmpty());
        Thread.sleep(500);

        assertThat(scripts.lines(), contains("TRIGGER|" + key(1) + "|New client|https://onms.example.com/1|new.sh"));
    }

    @Test
    public void doesNotExecuteWithTheOldConfigurationDuringAChange() throws Exception {
        manager.updated(pid, service(oldCommand, MATCH_ALL, "PT0.5S"));
        AlarmLifecycleListener listener = listeners.get(0);
        // The change stops at alarm 1 until alarm 2, which is next in the queue, is due
        AtomicBoolean slow = new AtomicBoolean();
        listener.handleNewOrUpdatedAlarm(slowAlarm(1, slow));
        listener.handleNewOrUpdatedAlarm(alarm(2));
        slow.set(true);

        manager.updated(pid, service(newCommand, MATCH_ALL, "PT0.5S"));
        slow.set(false);
        await(() -> scripts.lines().size() == 2);

        assertThat(scripts.column(4), everyItem(equalTo("new.sh")));
    }

    @Test
    public void failedRegistrationLeavesNoThread() throws Exception {
        failRegistration.set(true);

        manager.updated(pid, service(oldCommand, MATCH_ALL, null));

        await(() -> threads() == 0);
        assertThat(listeners, empty());
    }

    @Test
    public void usesTheDefaultsWithoutGlobalConfiguration() throws Exception {
        manager.updated(null);
        manager.updated(pid, service(oldCommand, MATCH_ALL, null));
        listeners.get(0).handleNewOrUpdatedAlarm(alarm(1));
        await(() -> !scripts.lines().isEmpty());

        assertThat(scripts.lines(), contains("TRIGGER|" + key(1) + "|OpenNMS|http://127.0.0.1:8980/opennms/alarm/detail.htm?id=1|old.sh"));
    }

    private long threads() {
        return TestSupport.threads(pid);
    }

    private static Dictionary<String, String> global(String client, String alarmDetailsUrlPattern) {
        Hashtable<String, String> properties = new Hashtable<>();
        properties.put("client", client);
        properties.put("alarmDetailsUrlPattern", alarmDetailsUrlPattern);
        return properties;
    }

    private static Dictionary<String, String> service(String command, String filter, String holdDownDelay) {
        Hashtable<String, String> properties = new Hashtable<>();
        if (command != null) {
            properties.put("shellCommand", command);
        }
        properties.put("commandTimeout", "5");
        properties.put("jexlFilter", filter);
        if (holdDownDelay != null) {
            properties.put("holdDownDelay", holdDownDelay);
        }
        return properties;
    }

    private static String key(int id) {
        return "uei.opennms.org/nodes/nodeDown::" + id;
    }

    /** An alarm that needs one second to give its reduction key while the flag is set. */
    private static Alarm slowAlarm(int id, AtomicBoolean slow) {
        Alarm alarm = alarm(id);
        return (Alarm) Proxy.newProxyInstance(Alarm.class.getClassLoader(), new Class<?>[] {Alarm.class}, (proxy, method, args) -> {
            if (method.getName().equals("getReductionKey") && slow.compareAndSet(true, false)) {
                Thread.sleep(1000);
            }
            return method.invoke(alarm, args);
        });
    }

    private static Alarm alarm(int id) {
        return ImmutableAlarm.newBuilder()
                .setId(id)
                .setReductionKey(key(id))
                .setSeverity(Severity.MAJOR)
                .setType(AlarmType.PROBLEM)
                .setLogMessage("Node is down")
                .build();
    }
}
