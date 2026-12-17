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

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;

import org.opennms.integration.api.v1.alarms.AlarmLifecycleListener;
import org.opennms.integration.api.v1.events.EventForwarder;
import org.opennms.integration.api.v1.model.InMemoryEvent;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;

/**
 * Scripts and stand-ins for the tests. The scripts are real, and write one line for each execution.
 */
final class TestSupport {

    private TestSupport() {
    }

    /** The executions of the scripts in one directory. */
    static class Scripts {
        private final File directory;
        private final File log;

        Scripts(File directory) {
            this.directory = directory;
            this.log = new File(directory, "executions.log");
        }

        File directory() {
            return directory;
        }

        /** Creates a script that records its action, reduction key, client, client URL and name. */
        String create(String name) throws IOException {
            return write(name, "echo \"$action|$reductionKey|$client|$clientUrl|" + name + "\" >> '" + log.getAbsolutePath() + "'\n");
        }

        /** Creates a script that does not complete before the tests end. */
        String createSlow(String name) throws IOException {
            return write(name, "echo started >> '" + log.getAbsolutePath() + "'\nexec /bin/sleep 60\n");
        }

        private String write(String name, String body) throws IOException {
            final File script = new File(directory, name);
            Files.write(script.toPath(), ("#!/bin/sh\n" + body).getBytes(StandardCharsets.UTF_8));
            if (!script.setExecutable(true)) {
                throw new IOException("Cannot make " + script + " executable");
            }
            return script.getAbsolutePath();
        }

        /** One line for each execution: action|reductionKey|client|clientUrl|script */
        List<String> lines() {
            if (!log.exists()) {
                return List.of();
            }
            try {
                return Files.readAllLines(log.toPath(), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }

        List<String> actions() {
            return column(0);
        }

        List<String> column(int index) {
            return lines().stream().map(line -> line.split("\\|", -1)[index]).collect(Collectors.toList());
        }

        void clear() {
            log.delete();
        }
    }

    /** Records the events that the plugin sends. */
    static class RecordingEventForwarder implements EventForwarder {
        final List<InMemoryEvent> events = new CopyOnWriteArrayList<>();

        @Override
        public void sendAsync(InMemoryEvent event) {
            events.add(event);
        }

        @Override
        public void sendSync(InMemoryEvent event) {
            events.add(event);
        }

        List<String> ueis() {
            return events.stream().map(InMemoryEvent::getUei).collect(Collectors.toList());
        }
    }

    /** A bundle context that keeps the registered alarm listeners in the given list. */
    @SuppressWarnings("unchecked")
    static BundleContext bundleContext(List<AlarmLifecycleListener> listeners, BooleanSupplier failRegistration) {
        return (BundleContext) Proxy.newProxyInstance(BundleContext.class.getClassLoader(), new Class<?>[] {BundleContext.class}, (proxy, method, args) -> {
            if (!method.getName().equals("registerService")) {
                throw new UnsupportedOperationException(method.getName());
            }
            if (failRegistration.getAsBoolean()) {
                throw new IllegalStateException("The bundle context is not valid");
            }
            final AlarmLifecycleListener listener = (AlarmLifecycleListener) args[1];
            listeners.add(listener);
            return Proxy.newProxyInstance(ServiceRegistration.class.getClassLoader(), new Class<?>[] {ServiceRegistration.class}, (p, m, a) -> {
                if (!m.getName().equals("unregister")) {
                    throw new UnsupportedOperationException(m.getName());
                }
                listeners.remove(listener);
                return null;
            });
        });
    }

    static void await(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("Condition not met in time");
            }
            Thread.sleep(20);
        }
    }

    static long threads(String pid) {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.getName().startsWith("ShellExecutor-executor-" + pid))
                .count();
    }
}
