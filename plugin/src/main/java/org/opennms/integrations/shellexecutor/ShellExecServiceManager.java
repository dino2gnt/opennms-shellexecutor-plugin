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
import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.Dictionary;
import java.util.IllegalFormatException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import org.opennms.integration.api.v1.alarms.AlarmLifecycleListener;
import org.opennms.integration.api.v1.events.EventForwarder;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.cm.ManagedService;
import org.osgi.service.cm.ManagedServiceFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.common.base.Strings;
import com.google.common.collect.Iterators;
import com.google.common.collect.Maps;

/**
 * This class is responsible for managing the lifecycle of {@link ShellExecutor}s
 * that correspond to the services configured in ${OPENNMS_HOME}/etc/org.opennms.plugins.shellexecutor.services-*.cfg files.
 *
 * Each service has its own command, filter and so on...
 *
 * It also receives the global configuration from org.opennms.plugins.shellexecutor.cfg. A change to either
 * configuration updates the executors in place, so that the alarms in their hold-down queues are kept.
 */
public class ShellExecServiceManager implements ManagedServiceFactory, ManagedService {
    private static final Logger LOG = LoggerFactory.getLogger(ShellExecServiceManager.class);

    public static final String CLIENT_PROP = "client";
    public static final String ALARM_DETAILS_URL_PATTERN_PROP = "alarmDetailsUrlPattern";
    public static final String COMMAND_PROP = "shellCommand";
    public static final String TIMEOUT_PROP = "commandTimeout";
    public static final String JEXL_FILTER_PROP = "jexlFilter";
    public static final String HOLD_DOWN_DELAY_PROP = "holdDownDelay";

    private final BundleContext bundleContext;
    private final EventForwarder eventForwarder;
    private final File workingDirectory;
    private ShellExecPluginConfig pluginConfig = new ShellExecPluginConfig(
            ShellExecPluginConfig.DEFAULT_CLIENT, ShellExecPluginConfig.DEFAULT_ALARM_DETAILS_URL_PATTERN);

    private static class Entity {
        private ShellExecServiceConfig config;
        private ShellExecutor plugin;
        private ServiceRegistration<AlarmLifecycleListener> alarmLifecycleListener;
    }

    private Map<String, Entity> entities = new LinkedHashMap<>();

    public ShellExecServiceManager(BundleContext bundleContext, EventForwarder eventForwarder) {
        this(bundleContext, eventForwarder, ShellExecutor.defaultWorkingDirectory());
    }

    ShellExecServiceManager(BundleContext bundleContext, EventForwarder eventForwarder, File workingDirectory) {
        this.bundleContext = Objects.requireNonNull(bundleContext);
        this.eventForwarder = Objects.requireNonNull(eventForwarder);
        this.workingDirectory = Objects.requireNonNull(workingDirectory);
    }

    @Override
    public String getName() {
        return "ShellExecutor Service Manager";
    }

    /**
     * The global configuration. Null when there is none, then the defaults apply.
     */
    @Override
    public synchronized void updated(Dictionary<String, ?> properties) {
        final Map<String, String> props = toMap(properties);
        final String urlPattern = props.getOrDefault(ALARM_DETAILS_URL_PATTERN_PROP, ShellExecPluginConfig.DEFAULT_ALARM_DETAILS_URL_PATTERN);
        try {
            // Each alarm would fail with this pattern, also the alarms in the hold-down queues
            String.format(urlPattern, 0);
        } catch (IllegalFormatException e) {
            LOG.error("Invalid global configuration: {} '{}' is not a valid format ({}). Write a percent sign as %%. "
                    + "The previous global configuration stays in use.", ALARM_DETAILS_URL_PATTERN_PROP, urlPattern, e.getMessage());
            return;
        }
        pluginConfig = new ShellExecPluginConfig(
                props.getOrDefault(CLIENT_PROP, ShellExecPluginConfig.DEFAULT_CLIENT), urlPattern);
        LOG.info("Global configuration: client={}, alarmDetailsUrlPattern={}", pluginConfig.getClient(), pluginConfig.getAlarmDetailsUrlPattern());
        entities.values().forEach(entity -> entity.plugin.reconfigure(pluginConfig, entity.config));
    }

    @Override
    public synchronized void updated(String pid, Dictionary<String, ?> properties) {
        final Entity existing = entities.get(pid);
        try {
            final ShellExecServiceConfig serviceConfig = toServiceConfig(pid, toMap(properties));
            if (existing != null) {
                LOG.info("Updating existing plugin for pid: {}", pid);
                existing.plugin.reconfigure(pluginConfig, serviceConfig);
                existing.config = serviceConfig;
            } else {
                LOG.info("Creating new plugin for pid: {}", pid);
                final Entity entity = new Entity();
                entity.config = serviceConfig;
                entity.plugin = new ShellExecutor(eventForwarder, pluginConfig, serviceConfig, workingDirectory);
                try {
                    entity.alarmLifecycleListener = bundleContext.registerService(AlarmLifecycleListener.class, entity.plugin, null);
                } catch (RuntimeException e) {
                    // The entity is not in the map yet, so nothing else can close the executor
                    entity.plugin.close();
                    throw e;
                }
                entities.put(pid, entity);
                LOG.info("Successfully started plugin for pid: {}", pid);
            }
        } catch (RuntimeException e) {
            // A service that runs keeps its alarms in hold-down, and can still execute the command for its open alarms
            LOG.error("Invalid configuration for pid: {}. {} {}", pid,
                    existing != null ? "The previous configuration of this service stays in use." : "This service executes no commands.",
                    e.getMessage());
            LOG.debug("Invalid configuration for pid: {}", pid, e);
        }
    }

    private static ShellExecServiceConfig toServiceConfig(String pid, Map<String, String> props) {
        final String holdDownDelayStr = props.get(HOLD_DOWN_DELAY_PROP);
        Duration holdDownDelay = null;
        if (!Strings.isNullOrEmpty(holdDownDelayStr)) {
            try {
                holdDownDelay = Duration.parse(holdDownDelayStr);
            } catch (DateTimeParseException e) {
                throw new IllegalArgumentException(HOLD_DOWN_DELAY_PROP + " '" + holdDownDelayStr + "' is not an ISO-8601 duration", e);
            }
        }
        final String commandTimeoutStr = props.get(TIMEOUT_PROP);
        int commandTimeout = 0;
        if (!Strings.isNullOrEmpty(commandTimeoutStr)) {
            try {
                commandTimeout = Integer.parseInt(commandTimeoutStr.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(TIMEOUT_PROP + " '" + commandTimeoutStr + "' is not a number of seconds", e);
            }
        }
        return new ShellExecServiceConfig(pid, props.get(COMMAND_PROP), commandTimeout, props.get(JEXL_FILTER_PROP), holdDownDelay);
    }

    private static Map<String, String> toMap(Dictionary<String, ?> properties) {
        if (properties == null) {
            return Map.of();
        }
        return Maps.toMap(Iterators.forEnumeration(properties.keys()), key -> String.valueOf(properties.get(key)));
    }

    @Override
    public synchronized void deleted(String pid) {
        final Entity entity = entities.remove(pid);
        if (entity != null) {
            LOG.info("Stopping plugin for pid: {}", pid);
            stop(entity);
        }
    }

    /** Stops all executors when the plugin stops. */
    public synchronized void destroy() {
        entities.values().forEach(ShellExecServiceManager::stop);
        entities.clear();
    }

    private static void stop(Entity entity) {
        try {
            entity.alarmLifecycleListener.unregister();
        } catch (IllegalStateException e) {
            LOG.debug("The alarm listener is already unregistered.");
        } finally {
            entity.plugin.close();
        }
    }
}
