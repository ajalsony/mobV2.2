# Codebase Summary

This document provides a brief overview of the files in the codebase.

## Root Directory

- **`main.py`**: The main entry point of the application. It provides a CLI menu for the user to select extraction options (full, communication, system, logs, media, etc.) and orchestrates the process using `ADBHandler`, `SessionManager`, and various extractors.

## `src/core`

- **`src/core/adb_handler.py`**: Handles interactions with the Android Debug Bridge (ADB). It includes methods to list devices, select a device, run shell commands, pull files, and get device properties.
- **`src/core/hash_manager.py`**: Manages cryptographic hashing for forensic evidence. It supports SHA256, SHA512, and MD5 hashing for files and strings, and can generate/verify file manifests.
- **`src/core/session_manager.py`**: Manages forensic sessions. It handles session creation (generating a unique ID), metadata storage, and evidence logging (tracking source path, local path, hash, and size).

## `src/extraction`

- **`src/extraction/extraction_orchestrator.py`**: The central coordinator for all extraction modules. It manages the execution of individual extractors, aggregates results, and generates a comprehensive "Master Report".
- **`src/extraction/apps_extractor.py`**: Extracts information about installed applications, including package names, versions, install dates, permissions, and usage statistics. It can also extract APK files.
- **`src/extraction/calendar_extractor.py`**: Extracts calendar events, attendees, and reminders from the device's calendar provider.
- **`src/extraction/call_logs_extractor.py`**: Extracts call history (incoming, outgoing, missed, etc.) including duration and timestamps.
- **`src/extraction/contacts_extractor.py`**: Extracts contact information (names, phone numbers, emails, addresses, organizations) from the contacts provider.
- **`src/extraction/sms_extractor.py`**: Extracts SMS and MMS messages. It groups messages by thread and generates conversation views. NOTE: May have limitations on Android 8+ due to privacy restrictions.
- **`src/extraction/system_info_extractor.py`**: Extracts detailed system information, including device build properties, accounts, network info (WiFi, Bluetooth), battery status, and storage usage.
- **`src/extraction/logs_extractor.py`**: Extracts system logs (logcat), dumpsys output (service info), and per-app logs.
- **`src/extraction/file_extractor.py`**: Extracts logical files from storage based on file extensions (images, videos, audio, documents).
- **`src/extraction/whatsapp_extractor.py`**: Extracts WhatsApp media files (images, videos, audio, documents, voice notes) from the standard WhatsApp media directory.
- **`src/extraction/hidden_artifacts_extractor.py`**: targeted extraction of "hidden" or high-value artifacts like thumbnails and specific cache directories. It separates extraction into non-root and root-only paths.
