
const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']);

const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const readline = require('readline');
require('dotenv').config();

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
});

function ask(question) {
    return new Promise(resolve => rl.question(question, resolve));
}

async function createFaculty() {
    try {
        const name = (await ask('Faculty name: ')).trim();
        const email = (await ask('Faculty college email: '))
            .trim()
            .toLowerCase();
        const password = await ask('Create faculty password: ');

        if (!name || !email || password.length < 8) {
            throw new Error(
                'Name, email and password (minimum 8 characters) are required.'
            );
        }

        const emailParts = email.split('@');

        if (
            emailParts.length !== 2 ||
            emailParts[1] !== 'vvit.net'
        ) {
            throw new Error(
                'Only approved @vvit.net faculty emails are allowed.'
            );
        }

        if (!process.env.MONGODB_URI) {
            throw new Error('MONGODB_URI missing in .env file.');
        }

        await mongoose.connect(process.env.MONGODB_URI);

        const userSchema = new mongoose.Schema({
            name: String,
            email: { type: String, unique: true },
            password: String,
            college: String,
            role: String
        });

        const User = mongoose.model('User', userSchema);

        const existing = await User.findOne({ email });

        if (existing) {
            throw new Error(
                'This email is already registered. Use another email.'
            );
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        await User.create({
            name,
            email,
            password: hashedPassword,
            college: 'VVIT',
            role: 'Faculty'
        });

        console.log('Faculty account created successfully!');

    } catch (error) {
        console.log('Error:', error.message);
    } finally {
        await mongoose.disconnect().catch(() => {});
        rl.close();
    }
}

createFaculty();
