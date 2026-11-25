import mongoose from "mongoose";

export async function connectDB() {
  // DB_NAME keeps the final app's data separate from the initial app's data
  const options = process.env.DB_NAME ? { dbName: process.env.DB_NAME } : {};
  await mongoose.connect(process.env.MONGO_URI, options);
  console.log("MongoDB connected");
}
