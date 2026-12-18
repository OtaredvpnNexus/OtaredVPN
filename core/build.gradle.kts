plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}
kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.core)
    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.core)
}

tasks.withType<Test> {
    useJUnit()
}

tasks.register<JavaExec>("genSamples") {
    group = "verification"
    description = "Generates sample sing-box configs from every supported protocol"
    mainClass = "io.otared.core.testutil.SampleConfigGeneratorKt"
    classpath = sourceSets["main"].runtimeClasspath
    if (project.hasProperty("outDir")) {
        args = listOf(project.property("outDir") as String)
    }
}
