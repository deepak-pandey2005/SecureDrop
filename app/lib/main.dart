import 'package:flutter/material.dart';

import 'screens/home_screen.dart';

void main() {
  runApp(const SecureDropApp());
}

class SecureDropApp extends StatelessWidget {
  const SecureDropApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'SecureDrop',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorSchemeSeed: Colors.teal,
        brightness: Brightness.dark,
        useMaterial3: true,
      ),
      home: const HomeScreen(),
    );
  }
}
