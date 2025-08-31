FROM ubuntu:20.04

ENV DEBIAN_FRONTEND=noninteractive
ENV ANDROID_HOME=/opt/android-sdk
ENV PATH=$PATH:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator

# Install dependencies
RUN apt-get update && apt-get install -y \
    openjdk-11-jdk wget unzip curl git python3 python3-pip \
    libgl1-mesa-dev libx11-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Android command line tools
RUN mkdir -p $ANDROID_HOME /root/.android && \
    wget https://dl.google.com/android/repository/commandlinetools-linux-9123335_latest.zip -O /tmp/cmdline-tools.zip && \
    unzip /tmp/cmdline-tools.zip -d $ANDROID_HOME/ && \
    mkdir -p $ANDROID_HOME/cmdline-tools/latest && \
    mv $ANDROID_HOME/cmdline-tools/* $ANDROID_HOME/cmdline-tools/latest/ || true

# Accept licenses
RUN yes | sdkmanager --licenses

# Install ARM system image + platform tools
RUN sdkmanager --install \
    "platform-tools" \
    "platforms;android-30" \
    "system-images;android-30;google_apis;arm64-v8a" \
    "build-tools;30.0.3" \
    "emulator"

# Create AVD with ARM image
RUN echo "no" | avdmanager create avd -n banking_avd -k "system-images;android-30;google_apis;arm64-v8a"


# Expose ADB and emulator ports
EXPOSE 5554 5555

# Boot emulator headless (no KVM, ARM emu)
CMD ["emulator", "-avd", "banking_avd", "-no-snapshot", "-no-audio", "-no-window", "-gpu", "off", "-netdelay", "none", "-netspeed", "full"]
