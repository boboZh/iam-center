package com.iam;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;

import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAPackage;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideOutsideOfPackage;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;

@AnalyzeClasses(packagesOf = IamApplication.class, importOptions = ImportOption.DoNotIncludeTests.class)
class ArchitectureTest {

    @ArchTest
    static final ArchRule packagesAreAcyclic = slices().matching("com.iam.(*)..")
            .should().beFreeOfCycles();

    @ArchTest
    static final ArchRule commonIsIndependent = noClasses().that().resideInAPackage("com.iam.common..")
            .should().dependOnClassesThat(resideInAPackage("com.iam..")
                    .and(resideOutsideOfPackage("com.iam.common..")));

    @ArchTest
    static final ArchRule adminIsAnEntryPoint = noClasses().that().resideOutsideOfPackage("com.iam.admin..")
            .should().dependOnClassesThat().resideInAPackage("com.iam.admin..");

    @ArchTest
    static final ArchRule useInjectedClock = noClasses()
            .should().callMethod(Instant.class, "now")
            .orShould().callMethod(LocalDateTime.class, "now")
            .orShould().callMethod(LocalDateTime.class, "now", ZoneId.class)
            .orShould().callMethod(System.class, "currentTimeMillis");

    @ArchTest
    static final ArchRule onlyClockConfigurationCreatesSystemClock = noClasses().that()
            .doNotHaveFullyQualifiedName("com.iam.common.ClockConfiguration")
            .should().callMethod(Clock.class, "systemUTC")
            .orShould().callMethod(Clock.class, "systemDefaultZone")
            .orShould().callMethod(Clock.class, "system", ZoneId.class);
}
