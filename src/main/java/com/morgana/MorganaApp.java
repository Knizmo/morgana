package com.morgana;

import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;

public class MorganaApp extends Application {

    @Override
    public void start(Stage stage) {
        Label placeholder = new Label("Morgana");
        Scene scene = new Scene(new StackPane(placeholder), 900, 600);

        stage.setTitle("Morgana");
        stage.setScene(scene);
        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
