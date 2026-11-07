package autosdls.core.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Files;
import java.nio.file.Path;

import autosdls.core.config.RunConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class RepeatMeasurementOptionsTest {
    @TempDir Path tmp;

    @Test
    void acceptsBooleansAndOverridesYaml() throws Exception {
        Path config = tmp.resolve("run.yaml");
        Files.writeString(config, "repeat_measurement: true\n");
        for (String value : new String[] {"true", "false"}) {
            var cli = new CommandLine(new AutoSdls());
            var parsed = cli.parseArgs("learn", "-a", "unused", "-c", config.toString(), "--repeat-measurement", value);
            AutoSdls.Learn learn = (AutoSdls.Learn) parsed.subcommand().commandSpec().userObject();
            assertEquals(Boolean.parseBoolean(value), learn.cfg.resolve().repeatMeasurement);
        }
        assertEquals(true, RunConfig.load(config).repeatMeasurement);
        var parsed = new CommandLine(new AutoSdls()).parseArgs("learn", "-a", "unused", "-c", config.toString());
        assertEquals(true, ((AutoSdls.Learn) parsed.subcommand().commandSpec().userObject()).cfg.resolve().repeatMeasurement);
        Files.writeString(config, "repeat_measurement: false\n");
        assertEquals(false, RunConfig.load(config).repeatMeasurement);
        assertEquals(false, RunConfig.defaults().repeatMeasurement);
    }

    @Test
    void rejectsNumericValuesAndMissingCliArgument() throws Exception {
        for (String value : new String[] {"0", "1", "3", "-1", "1.5", "yes"}) {
            assertThrows(CommandLine.ParameterException.class, () -> new CommandLine(new AutoSdls())
                    .parseArgs("learn", "-a", "unused", "--repeat-measurement", value));
        }
        assertThrows(CommandLine.ParameterException.class, () -> new CommandLine(new AutoSdls())
                .parseArgs("learn", "-a", "unused", "--repeat-measurement"));
        Path config = tmp.resolve("run.yaml");
        for (String value : new String[] {"0", "3", "2.5", "invalid"}) {
            Files.writeString(config, "repeat_measurement: " + value + "\n");
            assertThrows(IllegalArgumentException.class, () -> RunConfig.load(config));
        }
    }
}
