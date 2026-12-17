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

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.DelayQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.apache.commons.jexl3.JexlExpression;
import org.opennms.integration.api.v1.alarms.AlarmLifecycleListener;
import org.opennms.integration.api.v1.config.events.AlarmType;
import org.opennms.integration.api.v1.events.EventForwarder;
import org.opennms.integration.api.v1.model.Alarm;
import org.opennms.integration.api.v1.model.DatabaseEvent;
import org.opennms.integration.api.v1.model.EventParameter;
import org.opennms.integration.api.v1.model.IpInterface;
import org.opennms.integration.api.v1.model.MetaData;
import org.opennms.integration.api.v1.model.Node;
import org.opennms.integration.api.v1.model.NodeAssetRecord;
import org.opennms.integration.api.v1.model.Severity;
import org.opennms.integration.api.v1.model.immutables.ImmutableEventParameter;
import org.opennms.integration.api.v1.model.immutables.ImmutableInMemoryEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.common.base.Strings;
import com.google.common.util.concurrent.ThreadFactoryBuilder;

public class ShellExecutor implements AlarmLifecycleListener, Closeable {
    private static final Logger LOG = LoggerFactory.getLogger(ShellExecutor.class);

    private static final String SE_UEI_PREFIX = "uei.opennms.org/shellexecutor";
    private static final String SEND_EVENT_FAILED_UEI = SE_UEI_PREFIX + "/executionFailed";
    private static final String SEND_EVENT_SUCCESSFUL_UEI = SE_UEI_PREFIX + "/executionSuccessful";

    static final String ACTION_TRIGGER = "TRIGGER";
    static final String ACTION_ACKNOWLEDGE = "ACKNOWLEDGE";
    static final String ACTION_RESOLVE = "RESOLVE";
    static final String ACTION_DELETED = "DELETED";

    private final EventForwarder eventForwarder;
    private final File workingDirectory;
    private volatile ShellExecPluginConfig pluginConfig;
    private volatile ShellExecServiceConfig serviceConfig;
    private volatile JexlExpression jexlFilterExpression;
    private final DelayQueue<ShellExecutorTask> taskQueue;
    private final ExecutorService executor;

    /**
     * Used to track alarms that were filtered and for which no command was executed.
     */
    private final Set<Integer> alarmIdsFiltered = new ConcurrentSkipListSet<>();

    /**
     * The reduction keys of the alarms for which the TRIGGER command was executed and that are not resolved yet.
     * A later update of such an alarm can be in the hold-down queue when the alarm clears, and the command
     * must still be executed for the resolve.
     */
    private final Set<String> triggeredKeys = new HashSet<>();

    public ShellExecutor(EventForwarder eventForwarder, ShellExecPluginConfig pluginConfig, ShellExecServiceConfig serviceConfig) {
        this(eventForwarder, pluginConfig, serviceConfig, defaultWorkingDirectory());
    }

    ShellExecutor(EventForwarder eventForwarder, ShellExecPluginConfig pluginConfig, ShellExecServiceConfig serviceConfig, File workingDirectory) {
        this.eventForwarder = Objects.requireNonNull(eventForwarder);
        this.pluginConfig = Objects.requireNonNull(pluginConfig);
        this.serviceConfig = Objects.requireNonNull(serviceConfig);
        this.workingDirectory = Objects.requireNonNull(workingDirectory);
        // Compile first: an invalid filter must not leave a thread behind
        jexlFilterExpression = compileFilter(serviceConfig);
        taskQueue = new DelayQueue<>();
        executor = Executors.newSingleThreadExecutor(new ThreadFactoryBuilder().setNameFormat("ShellExecutor-executor-" + serviceConfig.getPid() + "-%d").build());
        executor.submit(new TaskConsumer());
    }

    static File defaultWorkingDirectory() {
        return new File(System.getProperty("user.dir") + "/etc/shellExecScripts");
    }

    /**
     * Applies a new configuration, also to the alarms in the hold-down queue. These keep their
     * remaining delay, and leave the queue when the new filter does not match them.
     *
     * @throws JexlFilterEngine.FilterException if the filter is not valid. The old configuration stays in use.
     */
    public synchronized void reconfigure(ShellExecPluginConfig newPluginConfig, ShellExecServiceConfig newServiceConfig) {
        Objects.requireNonNull(newPluginConfig);
        Objects.requireNonNull(newServiceConfig);
        jexlFilterExpression = compileFilter(newServiceConfig);
        pluginConfig = newPluginConfig;
        serviceConfig = newServiceConfig;

        for (ShellExecutorTask task : new ArrayList<>(taskQueue)) {
            taskQueue.remove(task);
            final Alarm alarm = task.getAlarm();
            final Map<String, String> envAlarm = processAlarm(alarm);
            if (envAlarm != null) {
                taskQueue.offer(new ShellExecutorTask(task.getFireAfter(), alarm, envAlarm));
            }
        }
    }

    private static JexlExpression compileFilter(ShellExecServiceConfig config) {
        return Strings.isNullOrEmpty(config.getJexlFilter()) ? null : JexlFilterEngine.compile(config.getJexlFilter());
    }

    private enum FilterResult {
        MATCHED,
        FILTERED,
        ERROR
    }

    private FilterResult shouldProcess(Alarm alarm) {
        if (alarm.getReductionKey().startsWith(SE_UEI_PREFIX)) {
            // Never forward alarms that the plugin itself creates
            return FilterResult.FILTERED;
        }
        if (jexlFilterExpression == null) {
            LOG.info("No JEXL expression found, not evaluating alarm.");
            return FilterResult.FILTERED;
        }
        try {
            return JexlFilterEngine.evaluate(jexlFilterExpression, alarm) ? FilterResult.MATCHED : FilterResult.FILTERED;
        } catch (JexlFilterEngine.FilterException e) {
            logFilterError(jexlFilterExpression, alarm, e);
            return FilterResult.ERROR;
        }
    }

    @Override
    public void handleAlarmSnapshot(List<Alarm> list) {
        // TODO
    }

    @Override
    public synchronized void handleNewOrUpdatedAlarm(Alarm alarm) {
        final Map<String, String> envAlarm = processAlarm(alarm);
        if (envAlarm == null) {
            return;
        }

        final String reductionKey = alarm.getReductionKey();
        try {
            switch (actionFor(alarm)) {
                case ACTION_TRIGGER:
                    enqueueTask(envAlarm, alarm);
                    break;
                case ACTION_ACKNOWLEDGE:
                    ackEvent(envAlarm, reductionKey);
                    break;
                case ACTION_RESOLVE:
                    resolveEvent(envAlarm, reductionKey);
                    break;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Filters the alarm and builds its environment. Returns null when there is nothing to execute.
     */
    private Map<String, String> processAlarm(Alarm alarm) {
        switch (shouldProcess(alarm)) {
            case FILTERED:
                // Remember the alarms that were filtered & not processed, so that we can skip
                // the deletes as well when we get callbacks for these
                alarmIdsFiltered.add(alarm.getId());
                return null;
            case ERROR:
                // Skip this update, but leave the filtered state alone so that a later delete
                // still executes the command for an alarm that was already triggered
                return null;
            case MATCHED:
                break;
        }
        // We may of previously filtered the alarm, but decided to process it now
        alarmIdsFiltered.remove(alarm.getId());

        try {
            return toEnvironment(alarm);
        } catch (RuntimeException e) {
            // Alarmd logs and swallows listener exceptions, so raise the failure event ourselves
            LOG.warn("Building environment for alarm with reduction-key: {} failed.", alarm.getReductionKey(), e);
            sendEvent(alarm.getReductionKey(), false, e.toString());
            return null;
        }
    }

    @Override
    public synchronized void handleDeletedAlarm(int alarmId, String reductionKey) {
        final boolean triggered = triggeredKeys.remove(reductionKey);
        if (alarmIdsFiltered.remove(alarmId)) {
            // This alarm was filtered out and no command executed
            return;
        }
        if (dequeueTasks(reductionKey) && !triggered) {
            return;
        }

        Map<String,String> e = new LinkedHashMap<>();
        e.put("action", ACTION_DELETED);
        e.put("reductionKey", reductionKey);
        LOG.info("Sending clear for deleted alarm with reduction-key: {}", reductionKey);
        try {
            if (!shellExecute(reductionKey, e)) {
                LOG.warn("Executing command for deleted alarm with reduction-key: {} failed.", reductionKey);
            } else {
                LOG.info("Command executed successfully for deleted alarm with reduction-key: {}", reductionKey);
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }

    private void enqueueTask(Map<String, String> envAlarm, Alarm alarm) {
        Duration holdDownDelay = serviceConfig.getHoldDownDelay();
        LOG.debug("Scheduling task to send event for alarm with reduction-key: {}, delay: {}", alarm.getReductionKey(), holdDownDelay);
        ShellExecutorTask task = new ShellExecutorTask(Instant.now().plus(holdDownDelay), alarm, envAlarm);
        taskQueue.offer(task);
        // Wake the consumer, because this task can be the first one that is due
        notifyAll();
    }

    private void resolveEvent(Map<String, String> envAlarm, String reductionKey) throws InterruptedException {
        LOG.debug("Resolving alarm with reduction-key: {}", reductionKey);
        final boolean triggered = triggeredKeys.remove(reductionKey);
        if (dequeueTasks(reductionKey) && !triggered) {
            return;
        }
        shellExecute(reductionKey, envAlarm);
    }

    private void ackEvent(Map<String, String> envAlarm, String reductionKey) throws InterruptedException {
        LOG.debug("Acknowledging alarm with reduction-key: {}", reductionKey);
        if (dequeueTasks(reductionKey) && !triggeredKeys.contains(reductionKey)) {
            return;
        }
        shellExecute(reductionKey, envAlarm);
    }

    private boolean dequeueTasks(String reductionKey) {
        if (taskQueue.removeIf(t -> t.getReductionKey().equals(reductionKey))) {
            // This alarm wasn't executed yet, and we've now cancelled that task
            LOG.debug("Task removed from queue for reduction-key: {}", reductionKey);
            return true;
        }
        return false;
    }


    public Map<String, String> toEnvironment(Alarm alarm) {
        final Map<String, String> e = new LinkedHashMap<>();
        e.put("client", pluginConfig.getClient());
        e.put("clientUrl", String.format(pluginConfig.getAlarmDetailsUrlPattern(), alarm.getId()));
        e.put("command", serviceConfig.getCommand());
        e.putAll(doPayload(alarm));
        return e;
    }

    static String actionFor(Alarm alarm) {
        if (Severity.CLEARED.equals(alarm.getSeverity()) || AlarmType.RESOLUTION.equals(alarm.getType())) {
            return ACTION_RESOLVE;
        } else if (alarm.isAcknowledged()) {
            return ACTION_ACKNOWLEDGE;
        }
        return ACTION_TRIGGER;
    }

    public static Map<String, String> doPayload(Alarm alarm) {
        final Map<String, String> e = new LinkedHashMap<>();
        e.put("reductionKey", alarm.getReductionKey());
        e.put("action", actionFor(alarm));

        // ID
        e.put("id", alarm.getId().toString());
        // Log message
        if (alarm.getLogMessage() != null)
            e.put("logmessage", alarm.getLogMessage().trim());
        // Description
        if (alarm.getDescription() != null)
            e.put("description", alarm.getDescription().trim());
        // Severity -> Severity
        e.put("severity", alarm.getSeverity().toString());
        // Use the node label as the source if available
        final Node node = alarm.getNode();
        if (node != null) {
            e.put("nodeId", String.valueOf(node.getId()));
            e.put("source", node.getLabel());
            // Add the event's nodelabel to details
            if (node.getLabel() != null && !e.containsKey("nodeLabel")) {
                e.put("nodeLabel", node.getLabel());
            }
            // node asset
            final NodeAssetRecord assetRecord = node.getAssetRecord();
            if (assetRecord != null && !e.containsKey("nodeAsset")) {
                StringBuilder assetkvlist = new StringBuilder();
                Map<String,String> assets = new LinkedHashMap<>();
                if (assetRecord.getBuilding() != null)
                   assets.put("building", assetRecord.getBuilding());
                if (assetRecord.getAssetNumber() != null)
                    assets.put("assetNumber", assetRecord.getAssetNumber());
                if (assetRecord.getDepartment() != null)
                    assets.put("department", assetRecord.getDepartment());
                if (assetRecord.getDescription() != null)
                    assets.put("description", assetRecord.getDescription());
                if (assetRecord.getDivision() != null)
                    assets.put("division", assetRecord.getDivision());
                if (assetRecord.getFloor() != null)
                    assets.put("floor", assetRecord.getFloor());
                if (assetRecord.getModelNumber() != null)
                    assets.put("modelNumber", assetRecord.getModelNumber());
                if (assetRecord.getOperatingSystem() != null)
                    assets.put("operatingSystem", assetRecord.getOperatingSystem());
                if (assetRecord.getRegion() != null)
                    assets.put("region", assetRecord.getRegion());
                if (assetRecord.getVendor() != null)
                    assets.put("vendor", assetRecord.getVendor());
                if (assetRecord.getGeolocation() != null)
                    assets.put("geolocation", assetRecord.getGeolocation().toString());
                assets.forEach((k, v) -> assetkvlist.append(k+"="+v+","));
                if (!assets.isEmpty())
                    e.put("nodeAsset", String.valueOf(assetkvlist.substring(0, assetkvlist.length() - 1)));
            }
            // Node meta
            final List<MetaData> metaData = node.getMetaData();
            if (metaData != null && !e.containsKey("nodeMetaData")) {
                StringBuilder metakvlist = new StringBuilder();
                metaData.forEach(m -> metakvlist.append(m.getContext()+"_"+m.getKey()+"="+m.getValue()+","));
                // trim off the last comma
                if (metakvlist.length() != 0)
                    e.put("nodeMetaData", String.valueOf(metakvlist.substring(0, metakvlist.length() - 1)));
            }
            // Add categories
            if (node.getCategories() != null && !e.containsKey("node_categories")) {
                StringBuilder catList = new StringBuilder();
                node.getCategories().forEach(k -> catList.append(k+","));
                if (catList.length() != 0)
                   e.put("node_categories", String.valueOf(catList.substring(0, catList.length() - 1)));
            }
            //Add the first IP address
            final List<IpInterface> ipInterfaces = node.getIpInterfaces();
            if (ipInterfaces != null && !ipInterfaces.isEmpty() && ipInterfaces.get(0).getIpAddress() != null
                    && !e.containsKey("node_ipAddress")) {
                e.put("node_ipAddress", ipInterfaces.get(0).getIpAddress().toString());
            }
        } else {
            e.put("source", "unknown");
        }
        // Add all of the event parameters as custom details
        final DatabaseEvent dbEvent = alarm.getLastEvent();
        if (dbEvent != null) {
            e.putAll(eparmsToMap(dbEvent.getParameters()));
        }
        return e;
    }

    protected static Map<String, String> eparmsToMap(List<EventParameter> eparms) {
        final Map<String, String> map = new LinkedHashMap<>();
        if (eparms == null) {
            return map;
        }
        eparms.forEach(p -> map.put(p.getName(), p.getValue()));
        return map;
    }

    /**
     * Not synchronized: a command that runs holds the lock for as long as its timeout. The interrupt stops
     * the consumer thread, also when it runs a command.
     */
    @Override
    public void close() {
        executor.shutdownNow();
        taskQueue.clear();
    }

    private static void logFilterError(JexlExpression expression, Alarm alarm, JexlFilterEngine.FilterException e) {
        LOG.warn("Failed to evaluate JEXL expression '{}' for alarm with reduction-key: {}: {}",
                expression.getSourceText(), alarm.getReductionKey(), e.getMessage());
        LOG.debug("JEXL evaluation failure for alarm with reduction-key: {}", alarm.getReductionKey(), e);
    }

    /**
     * Waits for the next task that is due and executes it. The wait releases the lock. The removal and the
     * execution hold it, so that a configuration change or an alarm update cannot come between them.
     */
    private synchronized void executeNextTask() throws InterruptedException {
        ShellExecutorTask task;
        while ((task = taskQueue.poll()) == null) {
            final ShellExecutorTask next = taskQueue.peek();
            if (next == null) {
                wait();
            } else {
                wait(Math.max(1, next.getDelay(TimeUnit.MILLISECONDS)));
            }
        }
        LOG.debug("Received ShellExecutorTask: {}", task);
        shellExecute(task.getReductionKey(), task.getEnvAlarm());
    }

    private class TaskConsumer implements Runnable {

        @Override
        public void run() {
            while (true) {
                try {
                    LOG.debug("Waiting for a task to become available...");
                    executeNextTask();
                } catch (InterruptedException e) {
                    LOG.info("TaskConsumer interrupted. Stopping.");
                    break;
                } catch (RuntimeException e) {
                    LOG.error("Executing the command for an alarm from the hold-down queue failed. Continuing with the next one.", e);
                }
            }
        }

    }

    /**
     * Executes the command and sends the result event. The caller must hold the lock.
     *
     * @return true if the command completed before the timeout
     * @throws InterruptedException if the thread was interrupted. The command is killed and no event is sent.
     */
    private boolean shellExecute(String reductionKey, Map<String, String> envAlarm) throws InterruptedException {
        LOG.info("Executing command for alarm with reduction-key: {}", reductionKey);
        if (ACTION_TRIGGER.equals(envAlarm.get("action"))) {
            triggeredKeys.add(reductionKey);
        }
        final String command = serviceConfig.getCommand();
        final int timeout = serviceConfig.getTimeout();
        ProcessBuilder pb = new ProcessBuilder(command);
        // clear the existing environment
        pb.environment().clear();
        Map<String, String> env = pb.environment();
        // Put the envAlarm into the process environment. The environment does not accept null.
        envAlarm.forEach((k, v) -> {
            if (k != null && v != null) {
                env.put(k, v);
            }
        });
        pb.directory(workingDirectory);
        pb.redirectErrorStream(true);
        boolean isFinished = false;
        Process p = null;
        StringBuilder commandOutput = new StringBuilder();
        try {
            p = pb.start();
            isFinished = p.waitFor(timeout, TimeUnit.SECONDS);
        }
        catch (InterruptedException e) {
            p.destroyForcibly();
            throw e;
        }
        catch (Exception e) {
            LOG.error("ShellExecutor command '{}' failed to run: {}", command, e.toString());
        }
        if (p != null && !isFinished) {
            LOG.error("ShellExecutor command '{}' did not run in the allotted {} second timeout and will be killed.", command, timeout);
            p.destroyForcibly();
        }
        if (p != null && isFinished) {
            try (BufferedReader processInputReader = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = processInputReader.readLine()) != null) {
                    commandOutput.append(line);
                    commandOutput.append("\n");
                }
            } catch (IOException e) {
                LOG.warn("Reading the output of ShellExecutor command '{}' failed: {}", command, e.toString());
            }
            if (p.exitValue() != 0) {
                LOG.error("ShellExecutor command '{}' exited with nonzero exit code and output: '{}'", command, commandOutput);
            } else {
                LOG.info("ShellExecutor command '{}' executed successfully. Output: '{}'", command, commandOutput);
            }
        }
        sendEvent(reductionKey, isFinished, commandOutput.toString());
        return isFinished;
    }

    private void sendEvent(String reductionKey, boolean success, String commandOutput) {
        final ImmutableInMemoryEvent.Builder event = ImmutableInMemoryEvent.newBuilder()
                .setUei(success ? SEND_EVENT_SUCCESSFUL_UEI : SEND_EVENT_FAILED_UEI)
                .setSource(ShellExecutor.class.getName())
                .addParameter(ImmutableEventParameter.newBuilder()
                        .setName("reductionKey")
                        .setValue(reductionKey)
                        .build())
                .addParameter(ImmutableEventParameter.newBuilder()
                        .setName("commandOutput")
                        .setValue(commandOutput)
                        .build())
                .addParameter(ImmutableEventParameter.newBuilder()
                        .setName("command")
                        .setValue(serviceConfig.getCommand())
                        .build())
                .addParameter(ImmutableEventParameter.newBuilder()
                        .setName("pid")
                        .setValue(serviceConfig.getPid())
                        .build());
        if (!success) {
            event.setNodeId(1);
        }
        eventForwarder.sendAsync(event.build());
    }
}
